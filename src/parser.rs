use crate::error::{Error, Result};
use crate::limits::ProtocolLimits;
use crate::response::{Response, UntaggedResponse};
use crate::types::{
    BodyDisposition, BodyExtensionData, BodyFields, BodyLanguage, BodyParameters, BodyPartKind,
    BodyStructure, ESearch, Envelope, EnvelopeAddress, FetchItem, FetchPartial, FetchResponse,
    Flag, ID_MAX_FIELDS, IdField, IdParameters, LegacySearch, ListExtendedItem, MailboxInfo,
    MailboxStatus, MessageBodyPart, MultipartBody, MultipartExtension, NamespaceDescription,
    NamespaceExtension, NamespaceResponse, Quota, QuotaResource, QuotaResourceName, QuotaRoot,
    ResponseCode, SequenceSet, SinglePartBody, SinglePartExtension, SortResult, Status,
    ThreadBranch, Value, Vanished, validate_id_parameters_inner,
};

const MAX_NESTING_DEPTH: usize = 100;
const MAX_NUMBER64: u64 = 9_223_372_036_854_775_807;

/// Parse one complete logical IMAP response using default protocol limits.
///
/// The input may contain embedded literals but must end at the final CRLF for
/// the response. Logical response assembly is performed by the transport layer.
pub fn parse_response(input: &[u8]) -> Result<Response> {
    parse_response_with_limits(input, ProtocolLimits::default())
}

/// Parse one complete logical IMAP response with explicit parser limits.
///
/// The logical-response byte limit is also enforced by the transport before
/// this function is normally called. Enforcing it here as well keeps direct
/// parser users consistent with client behavior. ESEARCH `ALL` data is kept in
/// compact form and therefore has no parser expansion limit.
pub fn parse_response_with_limits(input: &[u8], limits: ProtocolLimits) -> Result<Response> {
    if input.len() > limits.max_logical_response_bytes() {
        return Err(protocol(format!(
            "maximum logical response size of {} bytes exceeded",
            limits.max_logical_response_bytes()
        )));
    }
    if input.len() < 2 || !input.ends_with(b"\r\n") {
        return Err(protocol("response does not end with CRLF"));
    }

    let input = &input[..input.len() - 2];
    if input.is_empty() {
        return Err(protocol("empty response"));
    }

    let mut parser = Parser::new(input);
    match input[0] {
        b'+' => parse_continuation(&mut parser),
        b'*' => parse_untagged(&mut parser),
        _ => parse_tagged(&mut parser),
    }
}

fn protocol(message: impl Into<String>) -> Error {
    Error::Protocol(message.into())
}

fn parse_continuation(parser: &mut Parser<'_>) -> Result<Response> {
    parser.expect_byte(b'+')?;
    parser.consume_space()?;
    let text = decode_text(parser.remaining(), "continuation text")?;
    parser.advance_to_end();
    Ok(Response::Continuation { text })
}

fn parse_tagged(parser: &mut Parser<'_>) -> Result<Response> {
    let tag = parser.parse_bare_token()?;
    if tag.is_empty() || !tag.bytes().all(valid_tag_byte) {
        return Err(protocol("invalid response tag"));
    }
    parser.consume_space()?;
    let status = parse_status(parser)?;
    if matches!(status, Status::Preauth | Status::Bye) {
        return Err(protocol(
            "PREAUTH and BYE are not valid tagged response statuses",
        ));
    }
    let (code, text) = parse_resp_text(parser)?;
    parser.expect_end()?;
    Ok(Response::Tagged {
        tag,
        status,
        code,
        text,
    })
}

fn parse_untagged(parser: &mut Parser<'_>) -> Result<Response> {
    parser.expect_byte(b'*')?;
    parser.consume_space()?;
    if parser.is_eof() {
        return Err(protocol("empty untagged response"));
    }

    let raw_payload = parser.remaining();
    let first = parser.parse_bare_token()?;
    if first.is_empty() {
        return Err(protocol("empty untagged response name"));
    }

    if first.bytes().all(|byte| byte.is_ascii_digit()) {
        let sequence_number = first
            .parse::<u32>()
            .map_err(|_| protocol("invalid message sequence number"))?;
        parser.consume_space()?;
        let name = parser.parse_bare_token()?;
        if !name.bytes().all(valid_atom_byte) {
            return Err(protocol("invalid untagged response name"));
        }
        let upper_name = name.to_ascii_uppercase();
        return parse_numbered_untagged(
            parser,
            &first,
            sequence_number,
            &name,
            &upper_name,
            raw_payload,
        );
    }

    if !first.bytes().all(valid_atom_byte) {
        return Err(protocol("invalid untagged response name"));
    }
    let upper_name = first.to_ascii_uppercase();
    match upper_name.as_str() {
        "OK" | "NO" | "BAD" | "PREAUTH" | "BYE" => {
            let status = status_from_name(&upper_name)?;
            let (code, text) = parse_resp_text(parser)?;
            parser.expect_end()?;
            Ok(Response::Untagged(UntaggedResponse::Status {
                status,
                code,
                text,
            }))
        }
        "CAPABILITY" => {
            let capabilities = parse_atom_lines(parser)?;
            Ok(Response::Untagged(UntaggedResponse::Capability(
                capabilities,
            )))
        }
        "ENABLED" => {
            let capabilities = parse_atom_lines(parser)?;
            Ok(Response::Untagged(UntaggedResponse::Enabled(capabilities)))
        }
        "ID" => parse_id_response(parser),
        "LIST" => parse_list_response(parser),
        "LSUB" => parse_lsub_response(parser),
        "NAMESPACE" => parse_namespace_response(parser),
        "STATUS" => parse_status_response(parser),
        "QUOTA" => parse_quota_response(parser),
        "QUOTAROOT" => parse_quotaroot_response(parser),
        "FLAGS" => parse_flags_response(parser),
        "SEARCH" => parse_search_response(parser),
        "ESEARCH" => parse_esearch_response(parser),
        "SORT" => parse_sort_response(parser),
        "THREAD" => parse_thread_response(parser),
        "VANISHED" => parse_vanished_response(parser),
        _ => parse_other_response(parser, first, raw_payload),
    }
}

fn parse_numbered_untagged(
    parser: &mut Parser<'_>,
    sequence_text: &str,
    sequence_number: u32,
    name: &str,
    upper_name: &str,
    raw_payload: &[u8],
) -> Result<Response> {
    match upper_name {
        "EXISTS" => {
            finish_structured_response(parser)?;
            Ok(Response::Untagged(UntaggedResponse::Exists(
                sequence_number,
            )))
        }
        "RECENT" => {
            finish_structured_response(parser)?;
            Ok(Response::Untagged(UntaggedResponse::Recent(
                sequence_number,
            )))
        }
        "EXPUNGE" => {
            let sequence_number = parse_nz_u32_str(sequence_text, "EXPUNGE sequence number")?;
            finish_structured_response(parser)?;
            Ok(Response::Untagged(UntaggedResponse::Expunge(
                sequence_number,
            )))
        }
        "FETCH" => {
            let sequence_number = parse_nz_u32_str(sequence_text, "FETCH sequence number")?;
            parser.consume_space()?;
            let fetch = parse_fetch_response(sequence_number, parser)?;
            finish_structured_response(parser)?;
            Ok(Response::Untagged(UntaggedResponse::Fetch(fetch)))
        }
        _ => parse_other_response(parser, name.to_owned(), raw_payload),
    }
}

fn parse_status(parser: &mut Parser<'_>) -> Result<Status> {
    let name = parser.parse_bare_token()?.to_ascii_uppercase();
    status_from_name(&name)
}

fn status_from_name(name: &str) -> Result<Status> {
    match name {
        "OK" => Ok(Status::Ok),
        "NO" => Ok(Status::No),
        "BAD" => Ok(Status::Bad),
        "PREAUTH" => Ok(Status::Preauth),
        "BYE" => Ok(Status::Bye),
        _ => Err(protocol(format!("unknown status response {name:?}"))),
    }
}

fn parse_resp_text(parser: &mut Parser<'_>) -> Result<(Option<ResponseCode>, String)> {
    parser.consume_space()?;

    if parser.peek() == Some(b'[') {
        parser.consume();
        let start = parser.position();
        let mut end = start;
        let mut found = false;
        while end < parser.len() {
            match parser.byte_at(end) {
                b']' => {
                    found = true;
                    break;
                }
                b'\r' | b'\n' => return Err(protocol("line break in response code")),
                _ => end += 1,
            }
        }
        if !found {
            return Err(protocol("unterminated response code"));
        }
        let code_bytes = parser.slice(start, end);
        let code = parse_response_code(code_bytes)?;
        parser.set_position(end + 1);

        let text = if parser.is_eof() {
            String::new()
        } else {
            parser.consume_space()?;
            decode_text(parser.remaining(), "response text")?
        };
        parser.advance_to_end();
        Ok((Some(code), text))
    } else {
        let text = decode_text(parser.remaining(), "response text")?;
        parser.advance_to_end();
        Ok((None, text))
    }
}

fn parse_response_code(input: &[u8]) -> Result<ResponseCode> {
    let mut parser = Parser::new(input);
    let atom_original = parser.parse_bare_token()?;
    if atom_original.is_empty() {
        return Err(protocol("empty response code"));
    }
    let atom = atom_original.to_ascii_uppercase();
    if !atom.bytes().all(valid_atom_byte) {
        return Err(protocol("invalid response code atom"));
    }
    let rest = trim_spaces(parser.remaining());
    let rest_text = decode_text(rest, "response code data")?;

    let no_data = |rest: &[u8], code: ResponseCode| -> Result<ResponseCode> {
        if rest.is_empty() {
            Ok(code)
        } else {
            Err(protocol(format!(
                "unexpected data after {atom} response code"
            )))
        }
    };

    match atom.as_str() {
        "ALERT" => no_data(rest, ResponseCode::Alert),
        "PARSE" => no_data(rest, ResponseCode::Parse),
        "READ-ONLY" => no_data(rest, ResponseCode::ReadOnly),
        "READ-WRITE" => no_data(rest, ResponseCode::ReadWrite),
        "TRYCREATE" => no_data(rest, ResponseCode::TryCreate),
        "OVERQUOTA" => no_data(rest, ResponseCode::OverQuota),
        "UIDNOTSTICKY" => no_data(rest, ResponseCode::UidNotSticky),
        "CLOSED" => no_data(rest, ResponseCode::Closed),
        "NOMODSEQ" => no_data(rest, ResponseCode::NoModSeq),
        "BADCHARSET" => {
            if !rest.is_empty() {
                let mut list_parser = Parser::new(rest);
                let charsets = list_parser.parse_value()?;
                if !matches!(charsets, Value::List(_)) {
                    return Err(protocol("BADCHARSET data must be a parenthesized list"));
                }
                list_parser.expect_end()?;
            }
            Ok(ResponseCode::BadCharset)
        }
        "CAPABILITY" => {
            let capabilities: Vec<String> = rest_text
                .split_ascii_whitespace()
                .map(str::to_owned)
                .collect();
            if capabilities
                .iter()
                .any(|capability| !capability.bytes().all(valid_atom_byte))
            {
                return Err(protocol("invalid capability atom in response code"));
            }
            Ok(ResponseCode::Capability(capabilities))
        }
        "PERMANENTFLAGS" => {
            let mut list_parser = Parser::new(rest);
            let flags = parse_flag_list_value_with_wildcard(&mut list_parser, true)?;
            list_parser.expect_end()?;
            Ok(ResponseCode::PermanentFlags(flags))
        }
        "UIDNEXT" => Ok(ResponseCode::UidNext(parse_single_nz_u32(
            &rest_text, "UIDNEXT",
        )?)),
        "UIDVALIDITY" => Ok(ResponseCode::UidValidity(parse_single_nz_u32(
            &rest_text,
            "UIDVALIDITY",
        )?)),
        "UNSEEN" => Ok(ResponseCode::Unseen(parse_single_nz_u32(
            &rest_text, "UNSEEN",
        )?)),
        "HIGHESTMODSEQ" => Ok(ResponseCode::HighestModSeq(parse_single_modseq(
            &rest_text,
            "HIGHESTMODSEQ",
        )?)),
        "APPENDUID" => {
            let fields: Vec<&str> = rest_text.split_ascii_whitespace().collect();
            if fields.len() != 2 {
                return Err(protocol(
                    "APPENDUID requires uid validity and uid or uid-set",
                ));
            }
            validate_sequence_set_syntax(fields[1], false, "APPENDUID uid-set")?;
            let uid_validity = parse_nz_u32_str(fields[0], "APPENDUID uid validity")?;
            if fields[1].contains(',') || fields[1].contains(':') {
                Ok(ResponseCode::AppendUidSet {
                    uid_validity,
                    uid_set: fields[1].to_owned(),
                })
            } else {
                Ok(ResponseCode::AppendUid {
                    uid_validity,
                    uid: parse_nz_u32_str(fields[1], "APPENDUID uid")?,
                })
            }
        }
        "COPYUID" => {
            let fields: Vec<&str> = rest_text.split_ascii_whitespace().collect();
            if fields.len() != 3 {
                return Err(protocol("COPYUID requires uid validity and two uid sets"));
            }
            validate_sequence_set_syntax(fields[1], false, "COPYUID source uid-set")?;
            validate_sequence_set_syntax(fields[2], false, "COPYUID destination uid-set")?;
            Ok(ResponseCode::CopyUid {
                uid_validity: parse_nz_u32_str(fields[0], "COPYUID uid validity")?,
                source_uids: fields[1].to_owned(),
                destination_uids: fields[2].to_owned(),
            })
        }
        "MODIFIED" => {
            if rest_text.is_empty() || rest_text.split_ascii_whitespace().count() != 1 {
                return Err(protocol("MODIFIED requires one sequence-set argument"));
            }
            validate_sequence_set_syntax(&rest_text, true, "MODIFIED sequence-set")?;
            Ok(ResponseCode::Modified(rest_text))
        }
        _ => Ok(ResponseCode::Other {
            atom,
            data: if rest_text.is_empty() {
                None
            } else {
                Some(rest_text)
            },
        }),
    }
}

fn parse_atom_lines(parser: &mut Parser<'_>) -> Result<Vec<String>> {
    let mut atoms = Vec::new();
    if parser.is_eof() {
        return Ok(atoms);
    }
    parser.consume_space()?;
    while !parser.is_eof() {
        parser.skip_spaces();
        if parser.is_eof() {
            break;
        }
        let atom = parser.parse_bare_token()?;
        if !atom.bytes().all(valid_atom_byte) {
            return Err(protocol("invalid capability atom"));
        }
        atoms.push(atom);
    }
    Ok(atoms)
}

fn parse_mailbox_list_attributes(attributes: &[String], context: &str) -> Result<()> {
    let mut seen = Vec::new();
    for attribute in attributes {
        if !attribute.starts_with('\\') || !valid_flag_token(attribute, false) {
            return Err(protocol(format!(
                "invalid {context} mailbox-list attribute"
            )));
        }
        if attribute.eq_ignore_ascii_case("\\Recent") {
            return Err(protocol(format!(
                "\\Recent is not a valid {context} mailbox-list attribute"
            )));
        }
        let lower = attribute.to_ascii_lowercase();
        if seen.contains(&lower) {
            return Err(protocol(format!(
                "duplicate {context} mailbox-list attribute"
            )));
        }
        seen.push(lower);
    }
    Ok(())
}

fn parse_list_response(parser: &mut Parser<'_>) -> Result<Response> {
    parser.consume_space()?;
    let attributes = parse_flat_token_list(parser, "LIST attributes")?;
    parse_mailbox_list_attributes(&attributes, "LIST")?;

    parser.consume_space()?;
    let delimiter_value = parser.parse_value()?;
    let delimiter = match delimiter_value {
        Value::Nil => None,
        Value::Quoted(delimiter) => {
            let mut chars = delimiter.chars();
            match (chars.next(), chars.next()) {
                (Some(delimiter), None) => Some(delimiter),
                _ => {
                    return Err(protocol(
                        "LIST hierarchy delimiter must be NIL or one quoted character",
                    ));
                }
            }
        }
        _ => {
            return Err(protocol(
                "LIST hierarchy delimiter must be NIL or one quoted character",
            ));
        }
    };

    parser.consume_space()?;
    let name = parser.parse_astring_value("LIST mailbox name")?;

    let mut extended = Vec::new();
    parser.skip_spaces();
    if !parser.is_eof() {
        if parser.peek() != Some(b'(') {
            return Err(protocol("unexpected trailing data in LIST response"));
        }
        let value = parser.parse_value()?;
        let Value::List(items) = value else {
            return Err(protocol("LIST extended data must be a parenthesized list"));
        };
        extended = parse_list_extended_items(items)?;
        parser.skip_spaces();
    }
    parser.expect_end()?;

    Ok(Response::Untagged(UntaggedResponse::List(MailboxInfo {
        attributes,
        delimiter,
        name,
        extended,
    })))
}

fn parse_lsub_response(parser: &mut Parser<'_>) -> Result<Response> {
    parser.consume_space()?;
    let attributes = parse_flat_token_list(parser, "LSUB attributes")?;
    parse_mailbox_list_attributes(&attributes, "LSUB")?;

    parser.consume_space()?;
    let delimiter_value = parser.parse_value()?;
    let delimiter = match delimiter_value {
        Value::Nil => None,
        Value::Quoted(delimiter) => {
            let mut chars = delimiter.chars();
            match (chars.next(), chars.next()) {
                (Some(delimiter), None) => Some(delimiter),
                _ => {
                    return Err(protocol(
                        "LSUB hierarchy delimiter must be NIL or one quoted character",
                    ));
                }
            }
        }
        _ => {
            return Err(protocol(
                "LSUB hierarchy delimiter must be NIL or one quoted character",
            ));
        }
    };

    parser.consume_space()?;
    let name = parser.parse_astring_value("LSUB mailbox name")?;
    parser.expect_end()?;

    Ok(Response::Untagged(UntaggedResponse::Lsub(MailboxInfo {
        attributes,
        delimiter,
        name,
        extended: Vec::new(),
    })))
}

fn parse_list_extended_items(items: Vec<Value>) -> Result<Vec<ListExtendedItem>> {
    if !items.len().is_multiple_of(2) {
        return Err(protocol(
            "LIST extended data must contain complete tag/value pairs",
        ));
    }

    let mut extended = Vec::with_capacity(items.len() / 2);
    for pair in items.as_chunks::<2>().0 {
        let tag = parse_list_extended_tag(&pair[0])?;
        extended.push(parse_list_extended_item(&tag, &pair[1])?);
    }
    Ok(extended)
}

fn parse_list_extended_item(tag: &str, value: &Value) -> Result<ListExtendedItem> {
    if tag.eq_ignore_ascii_case("OLDNAME") {
        let Value::List(items) = value else {
            return Err(protocol(
                "OLDNAME data must be a parenthesized mailbox list",
            ));
        };
        if items.len() != 1 {
            return Err(protocol("OLDNAME data must contain exactly one mailbox"));
        }
        return Ok(ListExtendedItem::OldName(value_as_astring(
            &items[0],
            "OLDNAME mailbox",
        )?));
    }

    if tag.eq_ignore_ascii_case("CHILDINFO") {
        let Value::List(items) = value else {
            return Err(protocol(
                "CHILDINFO data must be a parenthesized selection-option list",
            ));
        };
        if items.is_empty() {
            return Err(protocol(
                "CHILDINFO data must contain at least one selection option",
            ));
        }
        let mut options = Vec::with_capacity(items.len());
        for item in items {
            let Value::Quoted(option) = item else {
                return Err(protocol(
                    "CHILDINFO selection options must be quoted strings",
                ));
            };
            if option.is_empty() {
                return Err(protocol("CHILDINFO selection options must not be empty"));
            }
            options.push(option.clone());
        }
        return Ok(ListExtendedItem::ChildInfo(options));
    }

    validate_list_extended_value(value)?;
    Ok(ListExtendedItem::Other {
        tag: tag.to_owned(),
        value: value.clone(),
    })
}

fn parse_list_extended_tag(value: &Value) -> Result<String> {
    let tag = value_as_astring(value, "LIST extended data item tag")?;
    if tag.is_empty() || !tag.bytes().all(valid_atom_byte) {
        return Err(protocol("LIST extended data item tag must be a valid atom"));
    }
    Ok(tag)
}

fn validate_list_extended_value(value: &Value) -> Result<()> {
    match value {
        Value::Number(_) => Ok(()),
        Value::Atom(atom) => validate_sequence_set_syntax(atom, true, "LIST extended data value"),
        Value::List(items) => {
            if items.is_empty() {
                return Ok(());
            }
            items.iter().try_for_each(validate_list_extended_component)
        }
        Value::Nil | Value::Quoted(_) | Value::Literal(_) | Value::Literal8(_) => Err(protocol(
            "unparenthesized LIST extended data must be a sequence set or number",
        )),
    }
}

fn validate_list_extended_component(value: &Value) -> Result<()> {
    match value {
        Value::Nil | Value::Number(_) | Value::Quoted(_) | Value::Literal(_) => Ok(()),
        Value::Atom(atom) if !atom.is_empty() && atom.bytes().all(valid_astring_byte) => Ok(()),
        Value::List(items) if !items.is_empty() => {
            items.iter().try_for_each(validate_list_extended_component)
        }
        _ => Err(protocol(
            "LIST extended data lists must contain astring values or non-empty nested lists",
        )),
    }
}

fn value_as_astring(value: &Value, context: &str) -> Result<String> {
    match value {
        Value::Atom(atom) if !atom.is_empty() && atom.bytes().all(valid_astring_byte) => {
            Ok(atom.clone())
        }
        Value::Number(number) => Ok(number.to_string()),
        Value::Quoted(text) => Ok(text.clone()),
        Value::Literal(bytes) => decode_text(bytes, context),
        _ => Err(protocol(format!(
            "{context} must be an atom, quoted string, or ordinary literal"
        ))),
    }
}

fn parse_id_response(parser: &mut Parser<'_>) -> Result<Response> {
    parser.consume_space()?;
    let parameters = if consume_nil_atom(parser) {
        IdParameters::Nil
    } else {
        parser.expect_byte(b'(')?;
        let mut fields = Vec::new();
        if !parser.consume_if(b')') {
            loop {
                if fields.len() == ID_MAX_FIELDS {
                    return Err(protocol(
                        "ID parameter lists must not contain more than 30 field-value pairs",
                    ));
                }

                let name = parse_id_string(parser, "ID field")?;
                parser.consume_space()?;
                let value = if consume_nil_atom(parser) {
                    None
                } else {
                    Some(parse_id_string(parser, "ID value")?)
                };
                fields.push(IdField { name, value });

                if parser.consume_if(b')') {
                    break;
                }
                parser.consume_space()?;
                if parser.is_eof() {
                    return Err(protocol("unterminated ID parameter list"));
                }
            }
        }
        IdParameters::List(fields)
    };
    parser.expect_end()?;
    validate_id_parameters_inner(&parameters).map_err(protocol)?;
    Ok(Response::Untagged(UntaggedResponse::Id(parameters)))
}

fn parse_id_string(parser: &mut Parser<'_>, context: &str) -> Result<Vec<u8>> {
    match parser.peek() {
        Some(b'"') => parse_id_quoted(parser),
        Some(b'{') => parser.parse_literal(false),
        Some(b'~') if parser.peek_next() == Some(b'{') => {
            Err(protocol(format!("literal8 is not valid in an {context}")))
        }
        _ => Err(protocol(format!(
            "expected quoted string or literal in {context}"
        ))),
    }
}

fn parse_id_quoted(parser: &mut Parser<'_>) -> Result<Vec<u8>> {
    parser.expect_byte(b'"')?;
    let mut output = Vec::new();
    loop {
        let byte = parser
            .consume()
            .ok_or_else(|| protocol("unterminated ID quoted string"))?;
        match byte {
            b'"' => break,
            b'\\' => {
                let escaped = parser
                    .consume()
                    .ok_or_else(|| protocol("unterminated ID quoted-string escape"))?;
                if !matches!(escaped, b'"' | b'\\') {
                    return Err(protocol("invalid ID quoted-string escape"));
                }
                output.push(escaped);
            }
            b'\r' | b'\n' => return Err(protocol("line break in ID quoted string")),
            0 => return Err(protocol("NUL octet in ID quoted string")),
            _ => output.push(byte),
        }
    }
    std::str::from_utf8(&output).map_err(|_| protocol("invalid UTF-8 in ID quoted string"))?;
    Ok(output)
}

fn parse_namespace_response(parser: &mut Parser<'_>) -> Result<Response> {
    parser.consume_space()?;
    let personal = parse_namespace_class(parser, "personal namespace")?;
    parser.consume_space()?;
    let other_users = parse_namespace_class(parser, "other-users namespace")?;
    parser.consume_space()?;
    let shared = parse_namespace_class(parser, "shared namespace")?;
    parser.expect_end()?;
    Ok(Response::Untagged(UntaggedResponse::Namespace(
        NamespaceResponse {
            personal,
            other_users,
            shared,
        },
    )))
}

fn parse_namespace_class(
    parser: &mut Parser<'_>,
    context: &str,
) -> Result<Vec<NamespaceDescription>> {
    if consume_nil_atom(parser) {
        return Ok(Vec::new());
    }

    parser.expect_byte(b'(')?;
    let mut descriptions = Vec::new();
    loop {
        parser.skip_spaces();
        if parser.consume_if(b')') {
            if descriptions.is_empty() {
                return Err(protocol(format!(
                    "{context} must contain at least one description when not NIL"
                )));
            }
            break;
        }
        if parser.is_eof() {
            return Err(protocol(format!("unterminated {context}")));
        }
        descriptions.push(parse_namespace_description(parser, context)?);
        parser.skip_spaces();
        if parser.consume_if(b')') {
            break;
        }
    }
    Ok(descriptions)
}

fn parse_namespace_description(
    parser: &mut Parser<'_>,
    context: &str,
) -> Result<NamespaceDescription> {
    parser.expect_byte(b'(')?;
    let prefix = parse_string_value(parser, "NAMESPACE prefix")?;
    parser.consume_space()?;
    let delimiter = parse_namespace_delimiter(parser)?;

    let mut extensions = Vec::new();
    loop {
        if parser.consume_if(b')') {
            break;
        }
        parser.consume_space()?;
        extensions.push(parse_namespace_extension(parser)?);
        if parser.is_eof() {
            return Err(protocol(format!("unterminated {context} description")));
        }
    }

    Ok(NamespaceDescription {
        prefix,
        delimiter,
        extensions,
    })
}

fn parse_namespace_delimiter(parser: &mut Parser<'_>) -> Result<Option<char>> {
    if consume_nil_atom(parser) {
        return Ok(None);
    }

    let delimiter = parser.parse_quoted()?;
    let mut chars = delimiter.chars();
    match (chars.next(), chars.next()) {
        (Some(delimiter), None) => Ok(Some(delimiter)),
        _ => Err(protocol(
            "NAMESPACE hierarchy delimiter must be NIL or one quoted character",
        )),
    }
}

fn parse_namespace_extension(parser: &mut Parser<'_>) -> Result<NamespaceExtension> {
    let name = parse_string_value(parser, "NAMESPACE extension name")?;
    parser.consume_space()?;
    parser.expect_byte(b'(')?;

    let mut values = Vec::new();
    values.push(parse_string_value(parser, "NAMESPACE extension value")?);
    loop {
        if parser.consume_if(b')') {
            break;
        }
        parser.consume_space()?;
        values.push(parse_string_value(parser, "NAMESPACE extension value")?);
        if parser.is_eof() {
            return Err(protocol("unterminated NAMESPACE extension values"));
        }
    }

    Ok(NamespaceExtension { name, values })
}

fn consume_nil_atom(parser: &mut Parser<'_>) -> bool {
    let mut advanced = parser.clone();
    let Ok(token) = advanced.parse_bare_token() else {
        return false;
    };
    if !token.eq_ignore_ascii_case("NIL") {
        return false;
    }
    *parser = advanced;
    true
}

fn parse_string_value(parser: &mut Parser<'_>, context: &str) -> Result<String> {
    match parser.peek() {
        Some(b'"') => parser.parse_quoted(),
        Some(b'{') => {
            let literal = parser.parse_literal(false)?;
            decode_text(&literal, context)
        }
        Some(b'~') if parser.peek_next() == Some(b'{') => {
            Err(protocol(format!("literal8 is not valid in {context}")))
        }
        _ => Err(protocol(format!("expected string in {context}"))),
    }
}

fn parse_status_response(parser: &mut Parser<'_>) -> Result<Response> {
    parser.consume_space()?;
    parser.parse_astring_value("STATUS mailbox name")?;
    parser.consume_space()?;
    parser.expect_byte(b'(')?;

    let mut status = MailboxStatus::default();
    loop {
        parser.skip_spaces();
        if parser.consume_if(b')') {
            break;
        }
        if parser.is_eof() {
            return Err(protocol("unterminated STATUS data list"));
        }

        let name = parser.parse_bare_token()?.to_ascii_uppercase();
        if !name.bytes().all(valid_atom_byte) {
            return Err(protocol("invalid STATUS item name"));
        }
        parser.consume_space()?;

        match name.as_str() {
            "MESSAGES" => status.messages = Some(parse_u32_value(parser, "MESSAGES")?),
            "RECENT" => status.recent = Some(parse_u32_value(parser, "RECENT")?),
            "UIDNEXT" => status.uid_next = Some(parse_nz_u32_value(parser, "UIDNEXT")?),
            "UIDVALIDITY" => status.uid_validity = Some(parse_nz_u32_value(parser, "UIDVALIDITY")?),
            "UNSEEN" => status.unseen = Some(parse_u32_value(parser, "UNSEEN")?),
            "DELETED" => status.deleted = Some(parse_u32_value(parser, "DELETED")?),
            "DELETED-STORAGE" => {
                status.deleted_storage = Some(parse_u64_value(parser, "DELETED-STORAGE")?);
            }
            "SIZE" => status.size = Some(parse_u64_value(parser, "SIZE")?),
            "HIGHESTMODSEQ" => {
                let value = parse_modseq_valzer_value(parser, "HIGHESTMODSEQ")?;
                status.highest_modseq = Some(value);
                status.modseq_supported = Some(value != 0);
            }
            _ => {
                parser.parse_value()?;
            }
        }
    }

    parser.expect_end()?;
    Ok(Response::Untagged(UntaggedResponse::MailboxStatus(status)))
}

fn parse_quota_resource_name(parser: &mut Parser<'_>) -> Result<QuotaResourceName> {
    let token = parser.parse_bare_token()?;
    if !token.bytes().all(valid_atom_byte) {
        return Err(protocol("invalid quota resource name atom"));
    }
    QuotaResourceName::parse(&token).map_err(|_| protocol("invalid quota resource name atom"))
}

fn parse_quota_response(parser: &mut Parser<'_>) -> Result<Response> {
    parser.consume_space()?;
    let root = parser.parse_astring_value("QUOTA root name")?;
    parser.consume_space()?;
    parser.expect_byte(b'(')?;

    let mut resources = Vec::new();
    if !parser.consume_if(b')') {
        loop {
            if parser.is_eof() {
                return Err(protocol("unterminated QUOTA resource list"));
            }

            let name = parse_quota_resource_name(parser)?;
            parser.consume_space()?;
            let usage = parse_u64_value(parser, "QUOTA resource usage")?;
            parser.consume_space()?;
            let limit = parse_u64_value(parser, "QUOTA resource limit")?;
            resources.push(QuotaResource { name, usage, limit });

            if parser.consume_if(b')') {
                break;
            }
            parser.consume_space()?;
        }
    }

    parser.expect_end()?;
    Ok(Response::Untagged(UntaggedResponse::Quota(Quota {
        root,
        resources,
    })))
}

fn parse_quotaroot_response(parser: &mut Parser<'_>) -> Result<Response> {
    parser.consume_space()?;
    let mailbox = parser.parse_astring_value("QUOTAROOT mailbox name")?;
    let mut roots = Vec::new();

    while !parser.is_eof() {
        parser.consume_space()?;
        roots.push(parser.parse_astring_value("QUOTAROOT quota root name")?);
    }

    Ok(Response::Untagged(UntaggedResponse::QuotaRoot(QuotaRoot {
        mailbox,
        roots,
    })))
}

fn parse_flags_response(parser: &mut Parser<'_>) -> Result<Response> {
    parser.consume_space()?;
    let flags = parse_flag_list_value(parser)?;
    parser.expect_end()?;
    Ok(Response::Untagged(UntaggedResponse::Flags(flags)))
}

fn parse_number_results_with_modseq(
    parser: &mut Parser<'_>,
    response_name: &str,
) -> Result<(Vec<u32>, Option<u64>)> {
    let mut numbers = Vec::new();
    let mut modseq = None;
    if parser.is_eof() {
        return Ok((numbers, modseq));
    }
    while !parser.is_eof() {
        parser.consume_space()?;
        if parser.is_eof() {
            return Err(protocol(format!(
                "{response_name} response must not end after a separator"
            )));
        }
        if parser.peek() == Some(b'(') {
            if numbers.is_empty() || modseq.is_some() {
                return Err(protocol(format!(
                    "{response_name} MODSEQ requires at least one result and must not repeat"
                )));
            }
            parser.expect_byte(b'(')?;
            let key = parser.parse_bare_token()?;
            if !key.eq_ignore_ascii_case("MODSEQ") {
                return Err(protocol(format!(
                    "{response_name} suffix must be a MODSEQ value"
                )));
            }
            parser.consume_space()?;
            let token = parser.parse_bare_token()?;
            modseq = Some(parse_modseq_value(
                &token,
                &format!("{response_name} MODSEQ"),
            )?);
            parser.expect_byte(b')')?;
            if !parser.is_eof() {
                return Err(protocol(format!(
                    "unexpected data after {response_name} MODSEQ"
                )));
            }
            break;
        }
        let token = parser.parse_bare_token()?;
        numbers.push(parse_nz_u32_str(
            &token,
            &format!("{response_name} result"),
        )?);
    }
    Ok((numbers, modseq))
}

fn parse_search_response(parser: &mut Parser<'_>) -> Result<Response> {
    let (numbers, modseq) = parse_number_results_with_modseq(parser, "SEARCH")?;
    Ok(Response::Untagged(UntaggedResponse::Search(LegacySearch {
        numbers,
        modseq,
    })))
}

fn parse_sort_response(parser: &mut Parser<'_>) -> Result<Response> {
    let (numbers, modseq) = parse_number_results_with_modseq(parser, "SORT")?;
    Ok(Response::Untagged(UntaggedResponse::Sort(SortResult {
        numbers,
        modseq,
    })))
}

fn parse_thread_response(parser: &mut Parser<'_>) -> Result<Response> {
    if parser.is_eof() {
        return Ok(Response::Untagged(UntaggedResponse::Thread(Vec::new())));
    }
    parser.consume_space()?;
    if parser.peek() != Some(b'(') {
        return Err(protocol("THREAD response data must be thread lists"));
    }

    let mut threads = Vec::new();
    while parser.peek() == Some(b'(') {
        threads.push(parse_thread_branch(parser, 0)?);
    }
    parser.expect_end()?;
    Ok(Response::Untagged(UntaggedResponse::Thread(threads)))
}

fn parse_thread_branch(parser: &mut Parser<'_>, depth: usize) -> Result<ThreadBranch> {
    if depth > MAX_NESTING_DEPTH {
        return Err(protocol("maximum THREAD nesting depth exceeded"));
    }
    parser.expect_byte(b'(')?;
    if parser.peek() == Some(b')') {
        return Err(protocol("THREAD thread lists must not be empty"));
    }

    let mut members = Vec::new();
    let mut nested = Vec::new();
    if parser.peek() == Some(b'(') {
        nested = parse_thread_nested(parser, depth)?;
    } else {
        loop {
            let token = parser.parse_bare_token()?;
            members.push(parse_nz_u32_str(&token, "THREAD member")?);

            if parser.peek() == Some(b')') {
                break;
            }
            parser.consume_space()?;
            match parser.peek() {
                Some(b'(') => {
                    nested = parse_thread_nested(parser, depth)?;
                    break;
                }
                Some(b')') | None => {
                    return Err(protocol("unterminated or malformed THREAD member list"));
                }
                Some(_) => {}
            }
        }
    }

    if nested.len() == 1 || (members.is_empty() && nested.len() < 2) {
        return Err(protocol(
            "THREAD nested splits require at least two branches",
        ));
    }
    parser.expect_byte(b')')?;
    Ok(ThreadBranch { members, nested })
}

fn parse_thread_nested(parser: &mut Parser<'_>, depth: usize) -> Result<Vec<ThreadBranch>> {
    let mut branches = Vec::new();
    while parser.peek() == Some(b'(') {
        branches.push(parse_thread_branch(parser, depth + 1)?);
    }
    if branches.len() < 2 {
        return Err(protocol(
            "THREAD nested splits require at least two branches",
        ));
    }
    Ok(branches)
}

fn parse_esearch_response(parser: &mut Parser<'_>) -> Result<Response> {
    let mut esearch = ESearch::default();
    let mut saw_return_data = false;
    let mut saw_uid_marker = false;

    while !parser.is_eof() {
        parser.skip_spaces();
        if parser.is_eof() {
            break;
        }

        if parser.peek() == Some(b'(') {
            if esearch.tag.is_some() || saw_uid_marker || saw_return_data {
                return Err(protocol("misplaced or duplicate ESEARCH TAG correlator"));
            }
            esearch.tag = Some(parse_esearch_correlator(parser)?);
            continue;
        }

        let key_original = parser.parse_bare_token()?;
        let key = key_original.to_ascii_uppercase();
        if key == "UID" {
            if saw_uid_marker || saw_return_data {
                return Err(protocol("misplaced or duplicate ESEARCH UID marker"));
            }
            esearch.uid = true;
            saw_uid_marker = true;
            continue;
        }

        parser.consume_space()?;
        saw_return_data = true;
        match key.as_str() {
            "MIN" => esearch.min = Some(parse_nz_u32_value(parser, "ESEARCH MIN")?),
            "MAX" => esearch.max = Some(parse_nz_u32_value(parser, "ESEARCH MAX")?),
            "MODSEQ" => esearch.modseq = Some(parse_modseq_value_parser(parser, "ESEARCH MODSEQ")?),
            "COUNT" => esearch.count = Some(parse_u32_value(parser, "ESEARCH COUNT")?),
            "ALL" => {
                let sequence_set =
                    parser.parse_sequence_set_value(true, "ESEARCH ALL sequence-set")?;
                esearch.all = Some(SequenceSet::from_validated(sequence_set));
            }
            _ => {
                parser.parse_value()?;
            }
        }
    }

    Ok(Response::Untagged(UntaggedResponse::ESearch(esearch)))
}

fn parse_esearch_correlator(parser: &mut Parser<'_>) -> Result<String> {
    parser.expect_byte(b'(')?;
    parser.skip_spaces();
    let key = parser.parse_bare_token()?;
    if !key.eq_ignore_ascii_case("TAG") {
        return Err(protocol("ESEARCH correlator must be (TAG tag)"));
    }
    parser.consume_space()?;
    let tag = parser.parse_astring_value("ESEARCH TAG correlator")?;
    parser.skip_spaces();
    parser.expect_byte(b')')?;
    Ok(tag)
}

fn validate_sequence_set_syntax(input: &str, allow_star: bool, context: &str) -> Result<()> {
    crate::types::validate_sequence_set_syntax(input, allow_star, context).map_err(protocol)
}

fn parse_vanished_response(parser: &mut Parser<'_>) -> Result<Response> {
    parser.consume_space()?;
    let vanished = decode_text(parser.remaining(), "VANISHED data")?;
    if vanished.is_empty() {
        return Err(protocol("VANISHED requires a sequence-set"));
    }
    const EARLIER_PREFIX: &str = "(EARLIER) ";
    let earlier = strip_ascii_prefix_ignore_case(&vanished, EARLIER_PREFIX).is_some();
    let sequence_set =
        strip_ascii_prefix_ignore_case(&vanished, EARLIER_PREFIX).unwrap_or(vanished.as_str());
    validate_sequence_set_syntax(sequence_set, false, "VANISHED uid-set")?;
    parser.advance_to_end();
    Ok(Response::Untagged(UntaggedResponse::Vanished(Vanished {
        earlier,
        uids: SequenceSet::from_validated(sequence_set.to_owned()),
    })))
}

fn parse_other_response(
    parser: &mut Parser<'_>,
    name: String,
    raw_payload: &[u8],
) -> Result<Response> {
    let data = parse_unknown_data(parser.clone());
    parser.advance_to_end();
    let raw = String::from_utf8_lossy(raw_payload).into_owned();
    Ok(Response::Untagged(UntaggedResponse::Other {
        name,
        data,
        raw,
    }))
}

fn parse_unknown_data(mut parser: Parser<'_>) -> Option<Value> {
    let mut values = Vec::new();
    parser.skip_spaces();
    while !parser.is_eof() {
        match parser.parse_value() {
            Ok(value) => values.push(value),
            Err(_) => return None,
        }
        parser.skip_spaces();
    }
    match values.len() {
        0 => None,
        1 => values.pop(),
        _ => Some(Value::List(values)),
    }
}

fn parse_envelope_value(value: Value) -> Result<Envelope> {
    let Value::List(fields) = value else {
        return Err(protocol("ENVELOPE must be a parenthesized list"));
    };
    if fields.len() != 10 {
        return Err(protocol("ENVELOPE must contain exactly ten fields"));
    }
    let mut fields = fields.into_iter();
    Ok(Envelope {
        date: parse_envelope_nstring(fields.next().unwrap(), "ENVELOPE date")?,
        subject: parse_envelope_nstring(fields.next().unwrap(), "ENVELOPE subject")?,
        from: parse_envelope_addresses(fields.next().unwrap(), "ENVELOPE from")?,
        sender: parse_envelope_addresses(fields.next().unwrap(), "ENVELOPE sender")?,
        reply_to: parse_envelope_addresses(fields.next().unwrap(), "ENVELOPE reply-to")?,
        to: parse_envelope_addresses(fields.next().unwrap(), "ENVELOPE to")?,
        cc: parse_envelope_addresses(fields.next().unwrap(), "ENVELOPE cc")?,
        bcc: parse_envelope_addresses(fields.next().unwrap(), "ENVELOPE bcc")?,
        in_reply_to: parse_envelope_nstring(fields.next().unwrap(), "ENVELOPE in-reply-to")?,
        message_id: parse_envelope_nstring(fields.next().unwrap(), "ENVELOPE message-id")?,
    })
}

fn parse_envelope_nstring(value: Value, context: &str) -> Result<Option<Vec<u8>>> {
    match value {
        Value::Nil => Ok(None),
        Value::Quoted(text) => Ok(Some(text.into_bytes())),
        Value::Literal(bytes) => Ok(Some(bytes)),
        Value::Literal8(_) => Err(protocol(format!("literal8 is not valid in {context}"))),
        _ => Err(protocol(format!(
            "{context} must be NIL, quoted, or a literal"
        ))),
    }
}

fn parse_envelope_addresses(value: Value, context: &str) -> Result<Vec<EnvelopeAddress>> {
    match value {
        Value::Nil => Ok(Vec::new()),
        Value::List(entries) => {
            if entries.is_empty() {
                return Err(protocol(format!(
                    "{context} address list must not be empty"
                )));
            }
            entries
                .into_iter()
                .map(|entry| {
                    let Value::List(fields) = entry else {
                        return Err(protocol(format!(
                            "{context} entries must be parenthesized addresses"
                        )));
                    };
                    if fields.len() != 4 {
                        return Err(protocol(format!(
                            "{context} addresses must contain exactly four fields"
                        )));
                    }
                    let mut fields = fields.into_iter();
                    Ok(EnvelopeAddress {
                        name: parse_envelope_nstring(fields.next().unwrap(), context)?,
                        adl: parse_envelope_nstring(fields.next().unwrap(), context)?,
                        mailbox: parse_envelope_nstring(fields.next().unwrap(), context)?,
                        host: parse_envelope_nstring(fields.next().unwrap(), context)?,
                    })
                })
                .collect()
        }
        _ => Err(protocol(format!(
            "{context} must be NIL or a parenthesized address list"
        ))),
    }
}

fn parse_body_structure_value(value: Value, allow_extensions: bool) -> Result<BodyStructure> {
    let Value::List(items) = value else {
        return Err(protocol("BODYSTRUCTURE must be a parenthesized list"));
    };
    if items.is_empty() {
        return Err(protocol("BODYSTRUCTURE must not be empty"));
    }
    if matches!(items[0], Value::List(_)) {
        parse_multipart_body_value(items, allow_extensions)
    } else {
        parse_single_part_body_value(items, allow_extensions)
    }
}

fn parse_multipart_body_value(items: Vec<Value>, allow_extensions: bool) -> Result<BodyStructure> {
    let mut parts = Vec::new();
    let mut index = 0_usize;
    while index < items.len() {
        if !matches!(items[index], Value::List(_)) {
            break;
        }
        parts.push(parse_body_structure_value(
            items[index].clone(),
            allow_extensions,
        )?);
        index += 1;
    }
    if parts.is_empty() {
        return Err(protocol("multipart BODYSTRUCTURE must contain a body part"));
    }
    if index >= items.len() {
        return Err(protocol(
            "multipart BODYSTRUCTURE is missing its media subtype",
        ));
    }
    let media_subtype = parse_body_string(&items[index], "multipart media subtype")?;
    index += 1;
    let extension = parse_multipart_extension(&items[index..], allow_extensions)?;
    Ok(BodyStructure::Multipart(MultipartBody {
        parts,
        media_subtype,
        extension,
    }))
}

fn parse_single_part_body_value(
    items: Vec<Value>,
    allow_extensions: bool,
) -> Result<BodyStructure> {
    if items.len() < 7 {
        return Err(protocol(
            "single-part BODYSTRUCTURE must contain media type, subtype, and body fields",
        ));
    }
    let media_type = parse_body_string(&items[0], "body media type")?;
    let media_subtype = parse_body_string(&items[1], "body media subtype")?;
    let fields = BodyFields {
        parameters: parse_body_parameters(&items[2], "body parameters")?,
        id: parse_envelope_nstring(items[3].clone(), "body part id")?,
        description: parse_envelope_nstring(items[4].clone(), "body part description")?,
        encoding: parse_body_string(&items[5], "body part encoding")?,
        octets: parse_body_number64(&items[6], "body part octet count")?,
    };

    let mut index = 7_usize;
    let kind = if media_type.eq_ignore_ascii_case(b"TEXT") {
        if items.len() <= index {
            return Err(protocol("text BODYSTRUCTURE is missing its line count"));
        }
        let lines = parse_body_number64(&items[index], "text body line count")?;
        index += 1;
        BodyPartKind::Text { lines }
    } else if media_type.eq_ignore_ascii_case(b"MESSAGE")
        && (media_subtype.eq_ignore_ascii_case(b"RFC822")
            || (media_subtype.eq_ignore_ascii_case(b"GLOBAL")
                && items.len() >= index + 3
                && matches!(items[index], Value::List(_))
                && matches!(items[index + 1], Value::List(_))
                && matches!(items[index + 2], Value::Number(_))))
    {
        if items.len() < index + 3 {
            return Err(protocol(
                "message BODYSTRUCTURE is missing envelope, body, or line count",
            ));
        }
        let envelope = parse_envelope_value(items[index].clone())?;
        let body = parse_body_structure_value(items[index + 1].clone(), allow_extensions)?;
        let lines = parse_body_number64(&items[index + 2], "message body line count")?;
        index += 3;
        BodyPartKind::Message(Box::new(MessageBodyPart {
            envelope,
            body: Box::new(body),
            lines,
        }))
    } else {
        BodyPartKind::Basic
    };

    let extension = parse_single_part_extension(&items[index..], allow_extensions)?;
    Ok(BodyStructure::SinglePart(SinglePartBody {
        media_type,
        media_subtype,
        fields,
        kind,
        extension,
    }))
}

fn parse_single_part_extension(
    items: &[Value],
    allow_extensions: bool,
) -> Result<Option<Box<SinglePartExtension>>> {
    if items.is_empty() {
        return Ok(None);
    }
    if !allow_extensions {
        return Err(protocol(
            "body extension data is not valid in a non-extensible BODY response",
        ));
    }
    Ok(Some(Box::new(SinglePartExtension {
        md5: parse_envelope_nstring(items[0].clone(), "body part MD5")?,
        data: parse_body_extension_data(&items[1..])?,
    })))
}

fn parse_multipart_extension(
    items: &[Value],
    allow_extensions: bool,
) -> Result<Option<Box<MultipartExtension>>> {
    if items.is_empty() {
        return Ok(None);
    }
    if !allow_extensions {
        return Err(protocol(
            "body extension data is not valid in a non-extensible BODY response",
        ));
    }
    Ok(Some(Box::new(MultipartExtension {
        parameters: parse_body_parameters(&items[0], "multipart body parameters")?,
        data: parse_body_extension_data(&items[1..])?,
    })))
}

fn parse_body_extension_data(items: &[Value]) -> Result<BodyExtensionData> {
    let disposition = if items.is_empty() {
        None
    } else {
        Some(parse_body_disposition(&items[0])?)
    };
    let language = if items.len() > 1 {
        Some(parse_body_language(&items[1])?)
    } else {
        None
    };
    let location = if items.len() > 2 {
        Some(parse_envelope_nstring(
            items[2].clone(),
            "body part location",
        )?)
    } else {
        None
    };
    let extensions = if items.len() > 3 {
        for extension in &items[3..] {
            validate_body_extension(extension)?;
        }
        items[3..].to_vec()
    } else {
        Vec::new()
    };
    Ok(BodyExtensionData {
        disposition,
        language,
        location,
        extensions,
    })
}

fn validate_body_extension(value: &Value) -> Result<()> {
    match value {
        Value::Nil | Value::Quoted(_) | Value::Literal(_) | Value::Number(_) => Ok(()),
        Value::List(values) => {
            if values.is_empty() {
                return Err(protocol("body extension list must not be empty"));
            }
            values.iter().try_for_each(validate_body_extension)
        }
        Value::Atom(_) | Value::Literal8(_) => Err(protocol(
            "body extension must be nstring, number, number64, or a list",
        )),
    }
}

fn parse_body_string(value: &Value, context: &str) -> Result<Vec<u8>> {
    match value {
        Value::Quoted(text) => Ok(text.as_bytes().to_vec()),
        Value::Literal(bytes) => Ok(bytes.clone()),
        Value::Literal8(_) => Err(protocol(format!("literal8 is not valid in {context}"))),
        _ => Err(protocol(format!(
            "{context} must be a quoted string or literal"
        ))),
    }
}

fn parse_body_parameters(value: &Value, context: &str) -> Result<Option<BodyParameters>> {
    match value {
        Value::Nil => Ok(None),
        Value::List(items) => {
            if items.is_empty() || items.len() % 2 != 0 {
                return Err(protocol(format!(
                    "{context} must contain complete name/value pairs"
                )));
            }
            let mut pairs = Vec::with_capacity(items.len() / 2);
            for index in (0..items.len()).step_by(2) {
                pairs.push((
                    parse_body_string(&items[index], context)?,
                    parse_body_string(&items[index + 1], context)?,
                ));
            }
            Ok(Some(pairs))
        }
        _ => Err(protocol(format!(
            "{context} must be NIL or a parenthesized pair list"
        ))),
    }
}

fn parse_body_disposition(value: &Value) -> Result<BodyDisposition> {
    match value {
        Value::Nil => Ok(BodyDisposition::Nil),
        Value::List(items) => {
            if items.len() != 2 {
                return Err(protocol(
                    "body disposition must contain a type and parameter list",
                ));
            }
            Ok(BodyDisposition::Value {
                disposition_type: parse_body_string(&items[0], "body disposition type")?,
                parameters: parse_body_parameters(&items[1], "body disposition parameters")?,
            })
        }
        _ => Err(protocol(
            "body disposition must be NIL or a parenthesized value",
        )),
    }
}

fn parse_body_language(value: &Value) -> Result<BodyLanguage> {
    match value {
        Value::Nil => Ok(BodyLanguage::Nil),
        Value::Quoted(_) | Value::Literal(_) => Ok(BodyLanguage::Single(parse_body_string(
            value,
            "body language",
        )?)),
        Value::List(items) => {
            if items.is_empty() {
                return Err(protocol("body language list must not be empty"));
            }
            Ok(BodyLanguage::List(
                items
                    .iter()
                    .map(|item| parse_body_string(item, "body language"))
                    .collect::<Result<Vec<_>>>()?,
            ))
        }
        _ => Err(protocol(
            "body language must be NIL, a string, or a string list",
        )),
    }
}

fn parse_body_number64(value: &Value, context: &str) -> Result<u64> {
    let Value::Number(number) = value else {
        return Err(protocol(format!("{context} must be a number")));
    };
    Ok(*number)
}

fn parse_fetch_response(sequence_number: u32, parser: &mut Parser<'_>) -> Result<FetchResponse> {
    parser.expect_byte(b'(')?;
    let mut items = Vec::new();
    parser.skip_spaces();

    if parser.consume_if(b')') {
        return Err(protocol("FETCH item list must not be empty"));
    }

    loop {
        if parser.is_eof() {
            return Err(protocol("unterminated FETCH item list"));
        }
        let item_name = parser.parse_fetch_item_name()?;
        parser.consume_space()?;
        items.push(parse_fetch_item(&item_name, parser)?);
        parser.skip_spaces();
        if parser.consume_if(b')') {
            break;
        }
        if parser.is_eof() {
            return Err(protocol("unterminated FETCH item list"));
        }
    }

    Ok(FetchResponse {
        sequence_number,
        items,
    })
}

fn parse_fetch_item(name: &FetchItemName, parser: &mut Parser<'_>) -> Result<FetchItem> {
    match name.base.as_str() {
        "UID" if !name.bracketed => Ok(FetchItem::Uid(parse_nz_u32_value(parser, "FETCH UID")?)),
        "FLAGS" if !name.bracketed => Ok(FetchItem::Flags(parse_flag_list_value(parser)?)),
        "INTERNALDATE" if !name.bracketed => {
            let value = parser.parse_value()?;
            match value {
                Value::Quoted(date) => Ok(FetchItem::InternalDate(date)),
                _ => Err(protocol("INTERNALDATE must be a quoted date-time")),
            }
        }
        "RFC822.SIZE" | "SIZE" if !name.bracketed => {
            Ok(FetchItem::Size(parse_u64_value(parser, "FETCH SIZE")?))
        }
        "ENVELOPE" if !name.bracketed => Ok(FetchItem::Envelope(parse_envelope_value(
            parser.parse_value()?,
        )?)),
        "BODYSTRUCTURE" if !name.bracketed => Ok(FetchItem::BodyStructure(
            parse_body_structure_value(parser.parse_value()?, true)?,
        )),
        "MODSEQ" if !name.bracketed => {
            let number = if parser.peek() == Some(b'(') {
                parser.expect_byte(b'(')?;
                parser.skip_spaces();
                let token = parser.parse_bare_token()?;
                let number = parse_modseq_value(&token, "MODSEQ")?;
                parser.skip_spaces();
                parser.expect_byte(b')')?;
                number
            } else {
                let token = parser.parse_bare_token()?;
                parse_modseq_value(&token, "MODSEQ")?
            };
            Ok(FetchItem::ModSeq(number))
        }
        "RFC822" | "RFC822.HEADER" | "RFC822.TEXT" if !name.bracketed => {
            let data = parse_nstring_bytes(parser, false)?;
            let section = match name.base.as_str() {
                "RFC822.HEADER" => Some("HEADER".to_owned()),
                "RFC822.TEXT" => Some("TEXT".to_owned()),
                _ => None,
            };
            Ok(FetchItem::Body { section, data })
        }
        "BODY" | "BODY.PEEK" if name.bracketed => {
            let data = parse_nstring_bytes(parser, false)?;
            let item = FetchItem::Body {
                section: name.section.clone(),
                data,
            };
            Ok(with_partial(item, name.partial))
        }
        "BINARY" | "BINARY.PEEK" if name.bracketed => {
            let data = parse_nstring_bytes(parser, true)?;
            let item = FetchItem::Binary {
                section: name.section.clone(),
                data,
            };
            Ok(with_partial(item, name.partial))
        }
        "BODY" if !name.bracketed => Ok(FetchItem::BodyStructure(parse_body_structure_value(
            parser.parse_value()?,
            false,
        )?)),
        "BODY.PEEK" if !name.bracketed => Err(protocol(
            "BODY.PEEK FETCH data requires a bracketed section",
        )),
        "BINARY" | "BINARY.PEEK" => Err(protocol("BINARY FETCH data requires a bracketed section")),
        "UID" | "FLAGS" | "INTERNALDATE" | "RFC822.SIZE" | "SIZE" | "ENVELOPE"
        | "BODYSTRUCTURE" | "MODSEQ" | "RFC822" | "RFC822.HEADER" | "RFC822.TEXT"
            if name.bracketed =>
        {
            Err(protocol(format!(
                "{} FETCH data must not have a bracketed section",
                name.base
            )))
        }
        _ => {
            let value = parser.parse_value()?;
            Ok(FetchItem::Raw {
                name: name.display_name(),
                value,
            })
        }
    }
}

fn with_partial(item: FetchItem, partial: Option<FetchPartial>) -> FetchItem {
    match partial {
        Some(partial) => FetchItem::Partial {
            item: Box::new(item),
            partial,
        },
        None => item,
    }
}

fn parse_u32_value(parser: &mut Parser<'_>, context: &str) -> Result<u32> {
    let token = parser.parse_bare_token()?;
    parse_u32_str(&token, context)
}

fn parse_nz_u32_value(parser: &mut Parser<'_>, context: &str) -> Result<u32> {
    let token = parser.parse_bare_token()?;
    parse_nz_u32_str(&token, context)
}

fn parse_u64_value(parser: &mut Parser<'_>, context: &str) -> Result<u64> {
    let token = parser.parse_bare_token()?;
    parse_u64_str(&token, context)
}

fn parse_nstring_bytes(parser: &mut Parser<'_>, allow_literal8: bool) -> Result<Option<Vec<u8>>> {
    match parser.parse_value()? {
        Value::Nil => Ok(None),
        Value::Quoted(value) => Ok(Some(value.into_bytes())),
        Value::Literal(value) => Ok(Some(value)),
        Value::Literal8(value) if allow_literal8 => Ok(Some(value)),
        Value::Literal8(_) => Err(protocol("literal8 is only valid for BINARY data")),
        _ => Err(protocol("message body data must be a string or NIL")),
    }
}

fn parse_flag_list_value(parser: &mut Parser<'_>) -> Result<Vec<Flag>> {
    parse_flag_list_value_with_wildcard(parser, false)
}

fn parse_flag_list_value_with_wildcard(
    parser: &mut Parser<'_>,
    allow_wildcard: bool,
) -> Result<Vec<Flag>> {
    let names = parse_flat_token_list(parser, "flags")?;
    names
        .iter()
        .map(|name| {
            if valid_flag_token(name, allow_wildcard) {
                Ok(flag_from_name(name))
            } else {
                Err(protocol("invalid flag syntax"))
            }
        })
        .collect()
}

fn parse_flat_token_list(parser: &mut Parser<'_>, context: &str) -> Result<Vec<String>> {
    parser.expect_byte(b'(')?;
    let mut values = Vec::new();
    loop {
        parser.skip_spaces();
        if parser.consume_if(b')') {
            break;
        }
        if parser.is_eof() {
            return Err(protocol(format!("unterminated {context} list")));
        }
        values.push(parser.parse_bare_token_permissive()?);
    }
    Ok(values)
}

fn valid_flag_token(name: &str, allow_wildcard: bool) -> bool {
    if name.eq_ignore_ascii_case("\\Seen")
        || name.eq_ignore_ascii_case("\\Answered")
        || name.eq_ignore_ascii_case("\\Flagged")
        || name.eq_ignore_ascii_case("\\Deleted")
        || name.eq_ignore_ascii_case("\\Draft")
        || name.eq_ignore_ascii_case("\\Recent")
    {
        return true;
    }
    if name == "\\*" {
        return allow_wildcard;
    }
    if let Some(extension) = name.strip_prefix('\\') {
        return !extension.is_empty() && extension.bytes().all(valid_atom_byte);
    }
    !name.is_empty() && name.bytes().all(valid_atom_byte)
}

fn flag_from_name(name: &str) -> Flag {
    if name.eq_ignore_ascii_case("\\Seen") {
        Flag::Seen
    } else if name.eq_ignore_ascii_case("\\Answered") {
        Flag::Answered
    } else if name.eq_ignore_ascii_case("\\Flagged") {
        Flag::Flagged
    } else if name.eq_ignore_ascii_case("\\Deleted") {
        Flag::Deleted
    } else if name.eq_ignore_ascii_case("\\Draft") {
        Flag::Draft
    } else if name.eq_ignore_ascii_case("\\Recent") {
        Flag::Recent
    } else {
        Flag::Keyword(name.to_owned())
    }
}

fn finish_structured_response(parser: &mut Parser<'_>) -> Result<()> {
    parser.skip_spaces();
    parser.expect_end()
}

fn parse_single_nz_u32(input: &str, context: &str) -> Result<u32> {
    if input.split_ascii_whitespace().count() != 1 {
        return Err(protocol(format!("{context} requires exactly one number")));
    }
    parse_nz_u32_str(input, context)
}

fn parse_single_modseq(input: &str, context: &str) -> Result<u64> {
    if input.split_ascii_whitespace().count() != 1 {
        return Err(protocol(format!("{context} requires exactly one number")));
    }
    parse_modseq_value(input, context)
}

fn parse_u32_str(input: &str, context: &str) -> Result<u32> {
    if input.is_empty() || !input.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(protocol(format!("{context} must be a decimal number")));
    }
    input
        .parse::<u32>()
        .map_err(|_| protocol(format!("{context} is out of range")))
}

fn parse_u64_str(input: &str, context: &str) -> Result<u64> {
    if input.is_empty() || !input.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(protocol(format!("{context} must be a decimal number")));
    }
    let number = input
        .parse::<u64>()
        .map_err(|_| protocol(format!("{context} is out of range")))?;
    if number > MAX_NUMBER64 {
        return Err(protocol(format!(
            "{context} exceeds the unsigned 63-bit range"
        )));
    }
    Ok(number)
}

fn parse_nz_u32_str(input: &str, context: &str) -> Result<u32> {
    if input.len() > 1 && input.starts_with('0') {
        return Err(protocol(format!(
            "{context} must not have a zero leading digit"
        )));
    }
    let number = parse_u32_str(input, context)?;
    if number == 0 {
        return Err(protocol(format!("{context} must be non-zero")));
    }
    Ok(number)
}

fn parse_nz_u64_str(input: &str, context: &str) -> Result<u64> {
    if input.len() > 1 && input.starts_with('0') {
        return Err(protocol(format!(
            "{context} must not have a zero leading digit"
        )));
    }
    let number = parse_u64_str(input, context)?;
    if number == 0 {
        return Err(protocol(format!("{context} must be non-zero")));
    }
    Ok(number)
}

fn parse_modseq_value(input: &str, context: &str) -> Result<u64> {
    // RFC 7162 uses 1*DIGIT with a positive numeric range constraint rather
    // than nz-number, so leading zero digits are valid when the numeric value
    // is positive.
    let number = parse_u64_str(input, context)?;
    if number == 0 {
        return Err(protocol(format!("{context} must be non-zero")));
    }
    Ok(number)
}

fn parse_modseq_valzer(input: &str, context: &str) -> Result<u64> {
    if input == "0" {
        Ok(0)
    } else {
        parse_modseq_value(input, context)
    }
}

fn parse_modseq_value_parser(parser: &mut Parser<'_>, context: &str) -> Result<u64> {
    let token = parser.parse_bare_token()?;
    parse_modseq_value(&token, context)
}

fn parse_modseq_valzer_value(parser: &mut Parser<'_>, context: &str) -> Result<u64> {
    let token = parser.parse_bare_token()?;
    parse_modseq_valzer(&token, context)
}

fn trim_spaces(mut input: &[u8]) -> &[u8] {
    while input.first() == Some(&b' ') {
        input = &input[1..];
    }
    while input.last() == Some(&b' ') {
        input = &input[..input.len() - 1];
    }
    input
}

fn decode_text(input: &[u8], context: &str) -> Result<String> {
    if input.iter().any(|byte| matches!(byte, 0 | b'\r' | b'\n')) {
        return Err(protocol(format!("invalid control character in {context}")));
    }
    std::str::from_utf8(input)
        .map(str::to_owned)
        .map_err(|_| protocol(format!("invalid UTF-8 in {context}")))
}

#[derive(Clone)]
struct Parser<'a> {
    input: &'a [u8],
    position: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, position: 0 }
    }

    fn len(&self) -> usize {
        self.input.len()
    }

    fn position(&self) -> usize {
        self.position
    }

    fn set_position(&mut self, position: usize) {
        self.position = position;
    }

    fn byte_at(&self, position: usize) -> u8 {
        self.input[position]
    }

    fn slice(&self, start: usize, end: usize) -> &'a [u8] {
        &self.input[start..end]
    }

    fn is_eof(&self) -> bool {
        self.position >= self.input.len()
    }

    fn remaining(&self) -> &'a [u8] {
        &self.input[self.position..]
    }

    fn advance_to_end(&mut self) {
        self.position = self.input.len();
    }

    fn peek(&self) -> Option<u8> {
        self.input.get(self.position).copied()
    }

    fn peek_next(&self) -> Option<u8> {
        self.input.get(self.position + 1).copied()
    }

    fn consume(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.position += 1;
        Some(byte)
    }

    fn consume_if(&mut self, expected: u8) -> bool {
        if self.peek() == Some(expected) {
            self.position += 1;
            true
        } else {
            false
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<()> {
        if self.consume_if(expected) {
            Ok(())
        } else {
            Err(protocol(format!(
                "expected byte {:?} at offset {}",
                expected as char, self.position
            )))
        }
    }

    fn expect_end(&self) -> Result<()> {
        if self.is_eof() {
            Ok(())
        } else {
            Err(protocol(format!(
                "unexpected trailing data at offset {}",
                self.position
            )))
        }
    }

    fn consume_space(&mut self) -> Result<()> {
        if self.consume_if(b' ') {
            Ok(())
        } else {
            Err(protocol(format!(
                "expected space at offset {}",
                self.position
            )))
        }
    }

    fn skip_spaces(&mut self) {
        while self.consume_if(b' ') {}
    }

    fn parse_bare_token(&mut self) -> Result<String> {
        self.parse_bare_token_with(valid_permissive_token_byte)
    }

    fn parse_bare_token_permissive(&mut self) -> Result<String> {
        self.parse_bare_token_with(valid_permissive_token_byte)
    }

    fn parse_bare_token_with(&mut self, valid_byte: fn(u8) -> bool) -> Result<String> {
        let start = self.position;
        while let Some(byte) = self.peek() {
            if matches!(byte, b' ' | b'(' | b')') {
                break;
            }
            if !valid_byte(byte) {
                return Err(protocol(format!(
                    "invalid byte in atom at offset {}",
                    self.position
                )));
            }
            self.position += 1;
        }
        if start == self.position {
            return Err(protocol(format!("expected atom at offset {start}")));
        }
        let bytes = &self.input[start..self.position];
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| protocol("invalid UTF-8 in atom"))
    }

    fn parse_value(&mut self) -> Result<Value> {
        self.parse_value_at_depth(0)
    }

    fn parse_astring_value(&mut self, context: &str) -> Result<String> {
        match self.peek() {
            Some(b'"') => self.parse_quoted(),
            Some(b'{') => {
                let literal = self.parse_literal(false)?;
                decode_text(&literal, context)
            }
            Some(b'~') if self.peek_next() == Some(b'{') => {
                Err(protocol(format!("literal8 is not valid in {context}")))
            }
            Some(_) => {
                let token = self.parse_bare_token()?;
                if token.bytes().all(valid_astring_byte) {
                    Ok(token)
                } else {
                    Err(protocol(format!("invalid astring in {context}")))
                }
            }
            None => Err(protocol(format!(
                "unexpected end of input while parsing {context}"
            ))),
        }
    }

    fn parse_sequence_set_value(&mut self, allow_star: bool, context: &str) -> Result<String> {
        let token = self.parse_bare_token()?;
        validate_sequence_set_syntax(&token, allow_star, context)?;
        Ok(token)
    }

    fn parse_value_at_depth(&mut self, depth: usize) -> Result<Value> {
        if depth > MAX_NESTING_DEPTH {
            return Err(protocol(
                "maximum parenthesized-list nesting depth exceeded",
            ));
        }
        match self.peek() {
            Some(b'(') => self.parse_list_at_depth(depth),
            Some(b'"') => self.parse_quoted().map(Value::Quoted),
            Some(b'{') => self.parse_literal(false).map(Value::Literal),
            Some(b'~') if self.peek_next() == Some(b'{') => {
                self.consume();
                self.parse_literal(true).map(Value::Literal8)
            }
            Some(_) => {
                let token = self.parse_bare_token()?;
                if token.eq_ignore_ascii_case("NIL") {
                    Ok(Value::Nil)
                } else if token.bytes().all(|byte| byte.is_ascii_digit()) {
                    let number = parse_u64_str(&token, "numeric value")?;
                    Ok(Value::Number(number))
                } else {
                    Ok(Value::Atom(token))
                }
            }
            None => Err(protocol("unexpected end of input while parsing value")),
        }
    }

    fn parse_list_at_depth(&mut self, depth: usize) -> Result<Value> {
        self.expect_byte(b'(')?;
        let mut values = Vec::new();
        loop {
            self.skip_spaces();
            if self.consume_if(b')') {
                break;
            }
            if self.is_eof() {
                return Err(protocol("unterminated parenthesized list"));
            }
            values.push(self.parse_value_at_depth(depth + 1)?);
        }
        Ok(Value::List(values))
    }

    fn parse_quoted(&mut self) -> Result<String> {
        self.expect_byte(b'"')?;
        let mut output = Vec::new();
        loop {
            let byte = self
                .consume()
                .ok_or_else(|| protocol("unterminated quoted string"))?;
            match byte {
                b'"' => break,
                b'\\' => {
                    let escaped = self
                        .consume()
                        .ok_or_else(|| protocol("unterminated quoted-string escape"))?;
                    if !matches!(escaped, b'"' | b'\\') {
                        return Err(protocol("invalid quoted-string escape"));
                    }
                    output.push(escaped);
                }
                b'\r' | b'\n' => return Err(protocol("line break in quoted string")),
                0x00..=0x1f | 0x7f => return Err(protocol("control character in quoted string")),
                _ => output.push(byte),
            }
        }
        std::str::from_utf8(&output)
            .map(str::to_owned)
            .map_err(|_| protocol("invalid UTF-8 in quoted string"))
    }

    fn parse_literal(&mut self, literal8: bool) -> Result<Vec<u8>> {
        self.expect_byte(b'{')?;
        let start = self.position;
        while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
            self.position += 1;
        }
        if start == self.position {
            return Err(protocol("literal length is missing"));
        }
        let length_text = std::str::from_utf8(&self.input[start..self.position])
            .map_err(|_| protocol("invalid literal length"))?;
        let length64 = parse_u64_str(length_text, "literal length")?;
        let length =
            usize::try_from(length64).map_err(|_| protocol("literal length is out of range"))?;
        if self.consume_if(b'+') {
            return Err(protocol(
                "non-synchronizing literals are not valid in server responses",
            ));
        }
        self.expect_byte(b'}')?;
        if self.consume() != Some(b'\r') || self.consume() != Some(b'\n') {
            return Err(protocol("literal length must be followed by CRLF"));
        }
        if self.remaining().len() < length {
            return Err(protocol("literal is truncated"));
        }
        let literal_bytes = &self.input[self.position..self.position + length];
        if !literal8 && literal_bytes.contains(&0) {
            return Err(protocol("NUL octet in ordinary literal"));
        }
        let literal = literal_bytes.to_vec();
        self.position += length;
        Ok(literal)
    }

    fn parse_fetch_item_name(&mut self) -> Result<FetchItemName> {
        let start = self.position;
        while let Some(byte) = self.peek() {
            if matches!(byte, b' ' | b')' | b'[') {
                break;
            }
            if !byte.is_ascii_alphanumeric() && !matches!(byte, b'.' | b'-' | b'_') {
                return Err(protocol(format!(
                    "invalid character in FETCH item name at offset {}",
                    self.position
                )));
            }
            self.position += 1;
        }
        if start == self.position {
            return Err(protocol(format!(
                "expected FETCH item name at offset {start}"
            )));
        }
        let base = std::str::from_utf8(&self.input[start..self.position])
            .map_err(|_| protocol("invalid UTF-8 in FETCH item name"))?
            .to_ascii_uppercase();

        let mut bracketed = false;
        let mut section = None;
        let mut partial = None;
        if self.consume_if(b'[') {
            bracketed = true;
            let scan = scan_bracketed_section(self.input, self.position)?;
            let section_bytes = &self.input[self.position..scan.end];
            let section_text = std::str::from_utf8(section_bytes)
                .map_err(|_| protocol("invalid UTF-8 in BODY section"))?;
            let binary_section = matches!(base.as_str(), "BINARY" | "BINARY.PEEK");
            if binary_section || matches!(base.as_str(), "BODY" | "BODY.PEEK") {
                validate_fetch_section(section_text, binary_section)?;
            }
            section = if section_text.is_empty() {
                None
            } else {
                Some(section_text.to_owned())
            };
            self.position = scan.end + 1;

            if self.consume_if(b'<') {
                let partial_start = self.position;
                while let Some(byte) = self.peek() {
                    if byte == b'>' {
                        break;
                    }
                    if !byte.is_ascii_digit() && byte != b'.' {
                        return Err(protocol("invalid character in FETCH partial range"));
                    }
                    self.position += 1;
                }
                let partial_bytes = &self.input[partial_start..self.position];
                if partial_start == self.position || !self.consume_if(b'>') {
                    return Err(protocol("unterminated or invalid FETCH partial range"));
                }
                partial = Some(parse_partial_range(partial_bytes)?);
            }
        }

        Ok(FetchItemName {
            base,
            bracketed,
            section,
            partial,
        })
    }
}

fn validate_fetch_section(section: &str, binary: bool) -> Result<()> {
    if section.is_empty() {
        return Ok(());
    }
    let valid = if binary {
        valid_section_part(section)
    } else {
        valid_body_section_spec(section)
    };
    if valid {
        Ok(())
    } else {
        Err(protocol("invalid BODY section syntax"))
    }
}

fn valid_body_section_spec(section: &str) -> bool {
    if valid_section_msgtext(section, false) {
        return true;
    }

    let numeric_len = section
        .bytes()
        .take_while(|byte| byte.is_ascii_digit() || *byte == b'.')
        .count();
    if numeric_len == section.len() {
        return valid_section_part(section);
    }
    if numeric_len == 0 || !section[..numeric_len].ends_with('.') {
        return false;
    }

    let part = &section[..numeric_len - 1];
    let text = &section[numeric_len..];
    valid_section_part(part) && valid_section_msgtext(text, true)
}

fn valid_section_msgtext(section: &str, allow_mime: bool) -> bool {
    if section.eq_ignore_ascii_case("HEADER") || section.eq_ignore_ascii_case("TEXT") {
        return true;
    }
    if allow_mime && section.eq_ignore_ascii_case("MIME") {
        return true;
    }

    let Some(mut rest) = strip_ascii_prefix_ignore_case(section, "HEADER.FIELDS") else {
        return false;
    };
    if let Some(not_rest) = strip_ascii_prefix_ignore_case(rest, ".NOT") {
        rest = not_rest;
    }
    let Some(header_list) = rest.strip_prefix(' ') else {
        return false;
    };
    !header_list.is_empty() && valid_header_list(header_list)
}

fn strip_ascii_prefix_ignore_case<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    let prefix_len = prefix.len();
    if input.len() < prefix_len
        || !input.as_bytes()[..prefix_len].eq_ignore_ascii_case(prefix.as_bytes())
    {
        return None;
    }
    Some(&input[prefix_len..])
}

fn valid_header_list(input: &str) -> bool {
    if !input.starts_with('(') || !input.ends_with(')') || input.len() < 3 {
        return false;
    }
    let fields = &input[1..input.len() - 1];
    !fields.is_empty()
        && fields
            .split(' ')
            .all(|field| !field.is_empty() && valid_header_field_name(field))
}

fn valid_header_field_name(field: &str) -> bool {
    if field.starts_with('"') {
        let mut parser = Parser::new(field.as_bytes());
        return parser.parse_quoted().is_ok() && parser.is_eof();
    }
    field.bytes().all(valid_astring_byte)
}

fn valid_section_part(part: &str) -> bool {
    !part.is_empty()
        && part.split('.').all(|component| {
            !component.is_empty()
                && !component.starts_with('0')
                && component.bytes().all(|byte| byte.is_ascii_digit())
                && component.parse::<u32>().is_ok()
        })
}

fn valid_astring_byte(byte: u8) -> bool {
    matches!(
        byte,
        0x21 | 0x23..=0x24 | 0x26..=0x27 | 0x2b..=0x5b | 0x5d | 0x5e..=0x7a | 0x7c..=0x7e
    )
}

fn parse_partial_range(input: &[u8]) -> Result<FetchPartial> {
    let text =
        std::str::from_utf8(input).map_err(|_| protocol("invalid UTF-8 in FETCH partial range"))?;
    let mut parts = text.split('.');
    let origin_text = parts.next().unwrap_or_default();
    let length_text = parts.next();
    if parts.next().is_some() {
        return Err(protocol("FETCH partial range contains multiple dots"));
    }

    let origin = parse_u64_str(origin_text, "FETCH partial origin")?;
    let length = length_text
        .map(|length| parse_nz_u64_str(length, "FETCH partial length"))
        .transpose()?;
    Ok(FetchPartial { origin, length })
}

fn valid_tag_byte(byte: u8) -> bool {
    matches!(
        byte,
        0x21 | 0x23..=0x24 | 0x26..=0x27 | 0x2c..=0x5b | 0x5d..=0x7a | 0x7c..=0x7e
    )
}

fn valid_atom_byte(byte: u8) -> bool {
    matches!(
        byte,
        0x21 | 0x23..=0x24 | 0x26..=0x27 | 0x2b..=0x5b | 0x5e..=0x7a | 0x7c..=0x7e
    )
}

fn valid_permissive_token_byte(byte: u8) -> bool {
    byte > 0x20 && byte != 0x7f && !matches!(byte, b'(' | b')' | b'"' | b'{' | b'}')
}

struct BracketScan {
    end: usize,
}

fn scan_bracketed_section(input: &[u8], start: usize) -> Result<BracketScan> {
    let mut position = start;
    let mut in_quote = false;
    let mut escaped = false;
    while position < input.len() {
        let byte = input[position];
        if matches!(byte, b'\r' | b'\n') {
            return Err(protocol("line break in BODY section"));
        }
        if in_quote {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_quote = false;
            }
        } else if byte == b'"' {
            in_quote = true;
        } else if byte == b']' {
            return Ok(BracketScan { end: position });
        }
        position += 1;
    }
    Err(protocol("unterminated BODY section"))
}

struct FetchItemName {
    base: String,
    bracketed: bool,
    section: Option<String>,
    partial: Option<FetchPartial>,
}

impl FetchItemName {
    fn display_name(&self) -> String {
        if !self.bracketed {
            return self.base.clone();
        }

        let mut display = format!(
            "{}[{}]",
            self.base,
            self.section.clone().unwrap_or_default()
        );
        if let Some(partial) = self.partial {
            display.push('<');
            display.push_str(&partial.origin.to_string());
            if let Some(length) = partial.length {
                display.push('.');
                display.push_str(&length.to_string());
            }
            display.push('>');
        }
        display
    }
}
