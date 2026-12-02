use crate::error::{Error, Result};
use crate::types::{
    AppendLiteralKind, Charset, IdParameters, ListExtendedOption, ListExtendedOptionValue,
    ListReturnOption, ListSelectOption, MAX_QUOTA_VALUE, QResyncSelection, QuotaLimit, SequenceSet,
    SortCriterion, StatusItem, ThreadAlgorithm, validate_id_parameters_inner,
};

fn invalid_input(message: &str) -> Error {
    Error::InvalidInput(message.to_owned())
}

pub fn validate_sequence_set(input: &str) -> Result<()> {
    crate::types::validate_sequence_set_syntax(input, true, "sequence sets")
        .map_err(Error::InvalidInput)
}

pub fn quote_astring(input: &str) -> Result<String> {
    let mut quoted = String::with_capacity(input.len() + 2);
    quoted.push('"');

    for character in input.chars() {
        match character {
            '"' | '\\' => {
                quoted.push('\\');
                quoted.push(character);
            }
            _ if character.is_control() => {
                return Err(invalid_input(
                    "strings containing control characters cannot be represented without literals",
                ));
            }
            _ => quoted.push(character),
        }
    }

    quoted.push('"');
    Ok(quoted)
}

fn is_atom_byte(byte: u8) -> bool {
    byte.is_ascii_graphic()
        && !matches!(byte, b'(' | b')' | b'{' | b'%' | b'*' | b'"' | b'\\' | b']')
}

fn validate_atom(value: &str, description: &str) -> Result<()> {
    if value.is_empty() {
        return Err(invalid_input(description));
    }
    if !value.bytes().all(is_atom_byte) {
        return Err(invalid_input(description));
    }
    Ok(())
}

fn validate_initial_response(response: &str) -> Result<&str> {
    if response.is_empty() || response == "=" {
        return Ok("=");
    }

    if !response.len().is_multiple_of(4) {
        return Err(invalid_input(
            "SASL initial responses must be padded base64 or '='",
        ));
    }

    let padding = response
        .bytes()
        .rev()
        .take_while(|byte| *byte == b'=')
        .count();
    if padding > 2 {
        return Err(invalid_input(
            "SASL initial responses must not have more than two base64 padding characters",
        ));
    }

    let data_len = response.len() - padding;
    if data_len == 0
        || !response
            .bytes()
            .take(data_len)
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
        || response.bytes().take(data_len).any(|byte| byte == b'=')
    {
        return Err(invalid_input(
            "SASL initial responses must contain only valid base64 characters",
        ));
    }

    Ok(response)
}

fn validate_protocol_fragment(input: &str, description: &str) -> Result<()> {
    if input.is_empty() || input.trim().is_empty() {
        return Err(invalid_input(description));
    }
    if input != input.trim() {
        return Err(invalid_input(description));
    }

    let mut in_quotes = false;
    let mut escaped = false;
    let mut parentheses = 0usize;
    let mut brackets = 0usize;

    for character in input.chars() {
        if !character.is_ascii() || matches!(character, '\x00'..='\x1f' | '\x7f') {
            return Err(invalid_input(description));
        }

        if in_quotes {
            if escaped {
                if !matches!(character, '"' | '\\') {
                    return Err(invalid_input(description));
                }
                escaped = false;
                continue;
            }

            match character {
                '\\' => escaped = true,
                '"' => in_quotes = false,
                _ => {}
            }
            continue;
        }

        match character {
            '"' => in_quotes = true,
            '(' => parentheses += 1,
            ')' => {
                parentheses = parentheses
                    .checked_sub(1)
                    .ok_or_else(|| invalid_input(description))?;
            }
            '[' => brackets += 1,
            ']' => {
                brackets = brackets
                    .checked_sub(1)
                    .ok_or_else(|| invalid_input(description))?;
            }
            '{' | '}' => return Err(invalid_input(description)),
            _ => {}
        }
    }

    if in_quotes || escaped || parentheses != 0 || brackets != 0 {
        return Err(invalid_input(description));
    }

    Ok(())
}

fn validate_flag(flag: &str) -> Result<()> {
    let atom = flag.strip_prefix('\\').unwrap_or(flag);
    if atom.is_empty() || !atom.bytes().all(is_atom_byte) {
        return Err(invalid_input(
            "flags must be system flags or non-empty IMAP atoms",
        ));
    }
    Ok(())
}

fn normalize_store_operation(operation: &str) -> Result<&'static str> {
    if operation.eq_ignore_ascii_case("FLAGS") {
        Ok("FLAGS")
    } else if operation.eq_ignore_ascii_case("+FLAGS") {
        Ok("+FLAGS")
    } else if operation.eq_ignore_ascii_case("-FLAGS") {
        Ok("-FLAGS")
    } else if operation.eq_ignore_ascii_case("FLAGS.SILENT") {
        Ok("FLAGS.SILENT")
    } else if operation.eq_ignore_ascii_case("+FLAGS.SILENT") {
        Ok("+FLAGS.SILENT")
    } else if operation.eq_ignore_ascii_case("-FLAGS.SILENT") {
        Ok("-FLAGS.SILENT")
    } else {
        Err(invalid_input(
            "STORE operations must be FLAGS, +FLAGS, or -FLAGS, optionally with .SILENT",
        ))
    }
}

fn validate_modseq(modseq: u64, context: &str) -> Result<()> {
    if modseq == 0 || modseq > 9_223_372_036_854_775_807 {
        return Err(invalid_input(context));
    }
    Ok(())
}

fn validate_modseq_valzer(modseq: u64, context: &str) -> Result<()> {
    if modseq > 9_223_372_036_854_775_807 {
        return Err(invalid_input(context));
    }
    Ok(())
}

fn validate_no_wildcards(sequence: &SequenceSet, context: &str) -> Result<()> {
    if sequence.contains_star() {
        return Err(invalid_input(context));
    }
    Ok(())
}

fn qresync_parameter(selection: &QResyncSelection) -> Result<String> {
    if selection.uid_validity == 0 {
        return Err(invalid_input("QRESYNC uid validity must be non-zero"));
    }
    validate_modseq(
        selection.highest_modseq,
        "QRESYNC mod-sequence must be non-zero and fit in an unsigned 63-bit integer",
    )?;

    let mut parameter = format!(
        "QRESYNC ({} {}",
        selection.uid_validity, selection.highest_modseq
    );
    if let Some(known_uids) = &selection.known_uids {
        validate_no_wildcards(known_uids, "QRESYNC known UIDs must not contain '*'")?;
        parameter.push(' ');
        parameter.push_str(known_uids.as_str());
    }
    if let Some((sequence_set, uid_set)) = &selection.sequence_match_data {
        validate_no_wildcards(
            sequence_set,
            "QRESYNC sequence match data must not contain '*'",
        )?;
        validate_no_wildcards(uid_set, "QRESYNC sequence match UIDs must not contain '*'")?;
        parameter.push_str(" (");
        parameter.push_str(sequence_set.as_str());
        parameter.push(' ');
        parameter.push_str(uid_set.as_str());
        parameter.push(')');
    }
    parameter.push(')');
    Ok(parameter)
}

fn select_with_parameters(command: &str, mailbox: &str, parameters: &str) -> Result<String> {
    validate_protocol_fragment(
        parameters,
        "SELECT parameters must be valid single-line ASCII protocol text",
    )?;
    Ok(format!(
        "{command} {} ({parameters})",
        quote_astring(mailbox)?
    ))
}

fn conditional_store_command(
    command: &str,
    sequence: &SequenceSet,
    modseq: u64,
    operation: &str,
    flags: &[&str],
) -> Result<String> {
    validate_modseq_valzer(
        modseq,
        "UNCHANGEDSINCE mod-sequence must fit in an unsigned 63-bit integer",
    )?;
    if flags.is_empty() {
        return Err(invalid_input("STORE requires at least one flag"));
    }
    for flag in flags {
        validate_flag(flag)?;
    }

    Ok(format!(
        "{command} {} (UNCHANGEDSINCE {modseq}) {} ({})",
        sequence.as_str(),
        normalize_store_operation(operation)?,
        flags.join(" ")
    ))
}

fn store_command(
    command: &str,
    sequence: &SequenceSet,
    operation: &str,
    flags: &[&str],
) -> Result<String> {
    if flags.is_empty() {
        return Err(invalid_input("STORE requires at least one flag"));
    }
    for flag in flags {
        validate_flag(flag)?;
    }

    Ok(format!(
        "{command} {} {} ({})",
        sequence.as_str(),
        normalize_store_operation(operation)?,
        flags.join(" ")
    ))
}

fn parse_ascii_digits(bytes: &[u8]) -> Option<u32> {
    let mut value = 0u32;
    for byte in bytes {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value * 10 + u32::from(byte - b'0');
    }
    Some(value)
}

fn is_leap_year(year: u32) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

fn validate_append_internal_date(internal_date: &str) -> Result<()> {
    const DESCRIPTION: &str = "APPEND internal dates must use IMAP date-time syntax";

    if internal_date.len() != 26 || !internal_date.is_ascii() {
        return Err(invalid_input(DESCRIPTION));
    }

    let bytes = internal_date.as_bytes();
    let day = match (bytes[0], bytes[1]) {
        (b' ', day) if day.is_ascii_digit() => u32::from(day - b'0'),
        (tens, ones) if tens.is_ascii_digit() && ones.is_ascii_digit() => {
            u32::from(tens - b'0') * 10 + u32::from(ones - b'0')
        }
        _ => return Err(invalid_input(DESCRIPTION)),
    };

    if bytes[2] != b'-'
        || bytes[6] != b'-'
        || bytes[11] != b' '
        || bytes[14] != b':'
        || bytes[17] != b':'
        || bytes[20] != b' '
        || !matches!(bytes[21], b'+' | b'-')
    {
        return Err(invalid_input(DESCRIPTION));
    }

    let month = match &internal_date[3..6] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return Err(invalid_input(DESCRIPTION)),
    };

    let year = parse_ascii_digits(&bytes[7..11]).ok_or_else(|| invalid_input(DESCRIPTION))?;
    let hour = parse_ascii_digits(&bytes[12..14]).ok_or_else(|| invalid_input(DESCRIPTION))?;
    let minute = parse_ascii_digits(&bytes[15..17]).ok_or_else(|| invalid_input(DESCRIPTION))?;
    let second = parse_ascii_digits(&bytes[18..20]).ok_or_else(|| invalid_input(DESCRIPTION))?;
    let zone_hour = parse_ascii_digits(&bytes[22..24]).ok_or_else(|| invalid_input(DESCRIPTION))?;
    let zone_minute =
        parse_ascii_digits(&bytes[24..26]).ok_or_else(|| invalid_input(DESCRIPTION))?;

    if year == 0
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
        || zone_hour > 23
        || zone_minute > 59
    {
        return Err(invalid_input(DESCRIPTION));
    }

    Ok(())
}

/// A serialized IMAP command argument byte string with zero or more embedded
/// synchronizing literal payloads.
///
/// `bytes` is the concatenation of the command arguments, literal framing, and
/// literal payloads. It is not always legal to write those bytes in one write:
/// for every range in `literal_payloads`, the sender must stop immediately
/// after the preceding `{n}\r\n` marker, wait for a command continuation
/// request, and only then write the payload. The high-level client implements
/// that framing. This type is byte-oriented because IMAP strings are CHAR8
/// rather than guaranteed UTF-8.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SerializedCommand {
    bytes: Vec<u8>,
    literal_payloads: Vec<std::ops::Range<usize>>,
}

impl SerializedCommand {
    pub(crate) fn new(bytes: Vec<u8>, literal_payloads: Vec<std::ops::Range<usize>>) -> Self {
        Self {
            bytes,
            literal_payloads,
        }
    }

    /// Concatenated command argument bytes, including literal framing and
    /// payload bytes. No tag or final command CRLF is included.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Payload byte ranges within [`Self::bytes`]. Each payload is a
    /// synchronizing literal and requires a continuation round-trip.
    pub fn literal_payloads(&self) -> &[std::ops::Range<usize>] {
        &self.literal_payloads
    }

    /// Whether the command contains literals requiring continuation handling.
    pub fn has_literals(&self) -> bool {
        !self.literal_payloads.is_empty()
    }

    /// Borrow the command as inline UTF-8 when no literals are present.
    pub fn as_inline_str(&self) -> Option<&str> {
        if self.has_literals() {
            return None;
        }
        std::str::from_utf8(&self.bytes).ok()
    }
}

fn quote_id_string(input: &[u8], output: &mut Vec<u8>) {
    output.push(b'"');
    for byte in input {
        if matches!(byte, b'"' | b'\\') {
            output.push(b'\\');
        }
        output.push(*byte);
    }
    output.push(b'"');
}

fn can_quote_id_string(input: &[u8]) -> bool {
    // Use the intersection of rev1 and rev2 quoted-string repertoires for the
    // preferred inline representation. Everything outside printable ASCII is
    // still representable as a synchronizing literal by id_serialized.
    input.iter().all(|byte| matches!(byte, 0x20..=0x7e))
}

fn serialize_id_string(
    input: &[u8],
    output: &mut Vec<u8>,
    literals: &mut Vec<std::ops::Range<usize>>,
) {
    if can_quote_id_string(input) {
        quote_id_string(input, output);
        return;
    }

    output.extend_from_slice(format!("{{{}}}\r\n", input.len()).as_bytes());
    let start = output.len();
    output.extend_from_slice(input);
    literals.push(start..start + input.len());
}

/// Serialize an RFC 2971 ID command when all strings can use the preferred
/// inline quoted representation.
///
/// This convenience intentionally has the same literal-free shape as the other
/// command builders. Use [`id_serialized`] (as the high-level client does) for
/// the complete RFC 2971 string repertoire, including non-ASCII, control, CR,
/// or LF octets represented by synchronizing literals.
pub fn id(parameters: &IdParameters) -> Result<String> {
    let serialized = id_serialized(parameters)?;
    serialized.as_inline_str().map(str::to_owned).ok_or_else(|| {
        invalid_input(
            "ID parameters requiring literal strings cannot be represented by command::id; use command::id_serialized",
        )
    })
}

/// Serialize an RFC 2971 ID command with full CHAR8 string support.
///
/// The exact input field order is preserved. Strings in the printable ASCII
/// quoted-string repertoire are emitted as quoted strings. Other non-NUL
/// octets are emitted as synchronizing literals, which are valid in both
/// IMAP4rev1 and IMAP4rev2 and do not depend on LITERAL+ support. Empty lists
/// serialize as `()` and are distinct from NIL.
pub fn id_serialized(parameters: &IdParameters) -> Result<SerializedCommand> {
    validate_id_parameters_inner(parameters).map_err(Error::InvalidInput)?;

    let mut output = b"ID".to_vec();
    let mut literals = Vec::new();
    match parameters {
        IdParameters::Nil => output.extend_from_slice(b" NIL"),
        IdParameters::List(fields) => {
            output.extend_from_slice(b" (");
            for (index, field) in fields.iter().enumerate() {
                if index != 0 {
                    output.push(b' ');
                }
                serialize_id_string(&field.name, &mut output, &mut literals);
                output.push(b' ');
                match &field.value {
                    Some(value) => serialize_id_string(value, &mut output, &mut literals),
                    None => output.extend_from_slice(b"NIL"),
                }
            }
            output.push(b')');
        }
    }

    Ok(SerializedCommand::new(output, literals))
}

pub fn login(username: &str, password: &str) -> Result<String> {
    Ok(format!(
        "LOGIN {} {}",
        quote_astring(username)?,
        quote_astring(password)?
    ))
}

pub fn authenticate(mechanism: &str, initial_response: Option<&str>) -> Result<String> {
    validate_atom(mechanism, "SASL mechanisms must be non-empty IMAP atoms")?;

    match initial_response {
        Some(response) => Ok(format!(
            "AUTHENTICATE {} {}",
            mechanism,
            validate_initial_response(response)?
        )),
        None => Ok(format!("AUTHENTICATE {mechanism}")),
    }
}

pub fn enable(capabilities: &[&str]) -> Result<String> {
    if capabilities.is_empty() {
        return Err(invalid_input("ENABLE requires at least one capability"));
    }
    for capability in capabilities {
        validate_atom(
            capability,
            "ENABLE capabilities must be non-empty IMAP atoms",
        )?;
    }

    Ok(format!("ENABLE {}", capabilities.join(" ")))
}

pub fn select(mailbox: &str) -> Result<String> {
    Ok(format!("SELECT {}", quote_astring(mailbox)?))
}

pub fn examine(mailbox: &str) -> Result<String> {
    Ok(format!("EXAMINE {}", quote_astring(mailbox)?))
}

pub fn select_condstore(mailbox: &str) -> Result<String> {
    select_with_parameters("SELECT", mailbox, "CONDSTORE")
}

pub fn examine_condstore(mailbox: &str) -> Result<String> {
    select_with_parameters("EXAMINE", mailbox, "CONDSTORE")
}

pub fn select_qresync(mailbox: &str, selection: &QResyncSelection) -> Result<String> {
    select_with_parameters("SELECT", mailbox, &qresync_parameter(selection)?)
}

pub fn examine_qresync(mailbox: &str, selection: &QResyncSelection) -> Result<String> {
    select_with_parameters("EXAMINE", mailbox, &qresync_parameter(selection)?)
}

pub fn create(mailbox: &str) -> Result<String> {
    Ok(format!("CREATE {}", quote_astring(mailbox)?))
}

pub fn delete(mailbox: &str) -> Result<String> {
    Ok(format!("DELETE {}", quote_astring(mailbox)?))
}

pub fn rename(from: &str, to: &str) -> Result<String> {
    Ok(format!(
        "RENAME {} {}",
        quote_astring(from)?,
        quote_astring(to)?
    ))
}

pub fn subscribe(mailbox: &str) -> Result<String> {
    Ok(format!("SUBSCRIBE {}", quote_astring(mailbox)?))
}

pub fn unsubscribe(mailbox: &str) -> Result<String> {
    Ok(format!("UNSUBSCRIBE {}", quote_astring(mailbox)?))
}

pub fn list(reference: &str, pattern: &str) -> Result<String> {
    Ok(format!(
        "LIST {} {}",
        quote_astring(reference)?,
        quote_astring(pattern)?
    ))
}

fn serialize_list_extended_option_components(
    components: &[ListExtendedOptionValue],
    output: &mut String,
) -> Result<()> {
    if components.is_empty() {
        return Err(invalid_input(
            "LIST extension option values must not contain empty component lists",
        ));
    }

    for (index, component) in components.iter().enumerate() {
        if index != 0 {
            output.push(' ');
        }
        match component {
            ListExtendedOptionValue::AString(value) => {
                output.push_str(&quote_astring(value)?);
            }
            ListExtendedOptionValue::List(nested) => {
                output.push('(');
                serialize_list_extended_option_components(nested, output)?;
                output.push(')');
            }
        }
    }
    Ok(())
}

fn serialize_list_extended_option(option: &ListExtendedOption) -> Result<String> {
    validate_atom(
        &option.name,
        "LIST extension option names must be non-empty IMAP atoms",
    )?;

    let mut serialized = option.name.clone();
    if let Some(value) = &option.value {
        if value.is_empty() {
            return Err(invalid_input(
                "LIST extension option values must not be empty",
            ));
        }
        serialized.push_str(" (");
        serialize_list_extended_option_components(value, &mut serialized)?;
        serialized.push(')');
    }
    Ok(serialized)
}

fn serialize_list_select_option(option: &ListSelectOption) -> Result<String> {
    match option {
        ListSelectOption::Subscribed => Ok("SUBSCRIBED".to_owned()),
        ListSelectOption::Remote => Ok("REMOTE".to_owned()),
        ListSelectOption::RecursiveMatch => Ok("RECURSIVEMATCH".to_owned()),
        ListSelectOption::Extension(extension) => serialize_list_extended_option(extension),
    }
}

fn serialize_list_return_option(option: &ListReturnOption) -> Result<String> {
    match option {
        ListReturnOption::Subscribed => Ok("SUBSCRIBED".to_owned()),
        ListReturnOption::Children => Ok("CHILDREN".to_owned()),
        ListReturnOption::Status(items) => {
            if items.is_empty() {
                return Err(invalid_input(
                    "LIST RETURN STATUS requires at least one status item",
                ));
            }
            let items = items
                .iter()
                .map(|item| item.as_str())
                .collect::<Vec<_>>()
                .join(" ");
            Ok(format!("STATUS ({items})"))
        }
        ListReturnOption::Extension(extension) => serialize_list_extended_option(extension),
    }
}

/// Serialize an extended LIST command using RFC 5258/RFC 9051 grammar.
///
/// The selection-option list is always emitted, even when empty, so a single
/// pattern still unambiguously uses extended LIST semantics rather than the
/// basic empty-pattern hierarchy probe. Multiple patterns are emitted in the
/// parenthesized RFC 5258 form; RFC 9051 servers accept multiple patterns only
/// when they also advertise LIST-EXTENDED. Empty return-option lists are
/// omitted because they are semantically equivalent to absent return options.
pub fn list_extended(
    selection_options: &[ListSelectOption],
    reference: &str,
    patterns: &[&str],
    return_options: &[ListReturnOption],
) -> Result<String> {
    if patterns.is_empty() {
        return Err(invalid_input("extended LIST requires at least one pattern"));
    }

    if selection_options
        .iter()
        .any(|option| matches!(option, ListSelectOption::RecursiveMatch))
        && !selection_options.iter().any(|option| {
            matches!(
                option,
                ListSelectOption::Subscribed | ListSelectOption::Extension(_)
            )
        })
    {
        return Err(invalid_input(
            "RECURSIVEMATCH requires a base LIST selection option",
        ));
    }

    let selection_options = selection_options
        .iter()
        .map(serialize_list_select_option)
        .collect::<Result<Vec<_>>>()?
        .join(" ");
    let mut command = format!("LIST ({selection_options}) {}", quote_astring(reference)?);

    if patterns.len() == 1 {
        command.push(' ');
        command.push_str(&quote_astring(patterns[0])?);
    } else {
        command.push_str(" (");
        for (index, pattern) in patterns.iter().enumerate() {
            if index != 0 {
                command.push(' ');
            }
            command.push_str(&quote_astring(pattern)?);
        }
        command.push(')');
    }

    if !return_options.is_empty() {
        let return_options = return_options
            .iter()
            .map(serialize_list_return_option)
            .collect::<Result<Vec<_>>>()?
            .join(" ");
        command.push_str(" RETURN (");
        command.push_str(&return_options);
        command.push(')');
    }

    Ok(command)
}

pub fn lsub(reference: &str, pattern: &str) -> Result<String> {
    Ok(format!(
        "LSUB {} {}",
        quote_astring(reference)?,
        quote_astring(pattern)?
    ))
}

pub fn namespace() -> String {
    "NAMESPACE".to_owned()
}

pub fn status(mailbox: &str, items: &[StatusItem]) -> Result<String> {
    if items.is_empty() {
        return Err(invalid_input("STATUS requires at least one status item"));
    }

    let items = items
        .iter()
        .map(|item| item.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    Ok(format!("STATUS {} ({items})", quote_astring(mailbox)?))
}

pub fn get_quota(root: &str) -> Result<String> {
    Ok(format!("GETQUOTA {}", quote_astring(root)?))
}

pub fn get_quota_root(mailbox: &str) -> Result<String> {
    Ok(format!("GETQUOTAROOT {}", quote_astring(mailbox)?))
}

fn validate_quota_limits(limits: &[QuotaLimit]) -> Result<()> {
    for (index, limit) in limits.iter().enumerate() {
        limit.name.validate()?;
        if limit.limit > MAX_QUOTA_VALUE {
            return Err(invalid_input(
                "quota resource limits must fit in an unsigned 63-bit integer",
            ));
        }
        if limits[..index].iter().any(|previous| {
            previous
                .name
                .as_str()
                .eq_ignore_ascii_case(limit.name.as_str())
        }) {
            return Err(invalid_input(
                "SETQUOTA resource limits must not contain duplicate resource names",
            ));
        }
    }
    Ok(())
}

/// Serialize SETQUOTA with a complete replacement list of resource limits.
///
/// The empty list is valid and requests removal of all resource limits from
/// the quota root. Resource limits not present in `limits` are discarded by
/// the server when the command succeeds; this function intentionally does not
/// merge with prior server-side state because that state is unknowable locally.
pub fn set_quota(root: &str, limits: &[QuotaLimit]) -> Result<String> {
    validate_quota_limits(limits)?;
    let limits = limits
        .iter()
        .map(|limit| format!("{} {}", limit.name.as_str(), limit.limit))
        .collect::<Vec<_>>()
        .join(" ");
    Ok(format!("SETQUOTA {} ({limits})", quote_astring(root)?))
}

fn validate_append_literal_len(message_len: usize) -> Result<()> {
    let max_literal_len = usize::try_from(i64::MAX).unwrap_or(usize::MAX);
    if message_len > max_literal_len {
        return Err(invalid_input(
            "APPEND message lengths must fit in an IMAP number64",
        ));
    }
    Ok(())
}

/// Serialize the leading part of one append-message, including its mandatory
/// space before the literal marker but no CRLF or payload bytes.
pub(crate) fn append_message_prefix(
    flags: &[&str],
    internal_date: Option<&str>,
    message_len: usize,
    literal_kind: AppendLiteralKind,
    non_sync_literal: bool,
) -> Result<String> {
    validate_append_literal_len(message_len)?;
    for flag in flags {
        validate_flag(flag)?;
    }

    let mut prefix = String::new();
    if !flags.is_empty() {
        prefix.push_str(" (");
        prefix.push_str(&flags.join(" "));
        prefix.push(')');
    }
    if let Some(internal_date) = internal_date {
        validate_append_internal_date(internal_date)?;
        prefix.push(' ');
        prefix.push_str(&quote_astring(internal_date)?);
    }

    match literal_kind {
        AppendLiteralKind::Literal => prefix.push_str(" {"),
        AppendLiteralKind::Literal8 => prefix.push_str(" ~{"),
    }
    prefix.push_str(&message_len.to_string());
    if non_sync_literal {
        prefix.push('+');
    }
    prefix.push('}');
    Ok(prefix)
}

pub fn append_prefix(
    mailbox: &str,
    flags: &[&str],
    internal_date: Option<&str>,
    message_len: usize,
    non_sync_literal: bool,
) -> Result<String> {
    let message_prefix = append_message_prefix(
        flags,
        internal_date,
        message_len,
        AppendLiteralKind::Literal,
        non_sync_literal,
    )?;
    Ok(format!(
        "APPEND {}{}",
        quote_astring(mailbox)?,
        message_prefix
    ))
}

pub fn check() -> String {
    "CHECK".to_owned()
}

pub fn close() -> String {
    "CLOSE".to_owned()
}

pub fn unselect() -> String {
    "UNSELECT".to_owned()
}

pub fn expunge() -> String {
    "EXPUNGE".to_owned()
}

fn charset_wire(charset: &Charset) -> Result<String> {
    if charset.as_str().bytes().all(is_atom_byte) {
        Ok(charset.as_str().to_owned())
    } else {
        quote_astring(charset.as_str())
    }
}

fn sort_criteria_wire(criteria: &[SortCriterion]) -> Result<String> {
    if criteria.is_empty() {
        return Err(invalid_input("SORT requires at least one sort criterion"));
    }

    let mut output = String::from("(");
    for (index, criterion) in criteria.iter().enumerate() {
        if index != 0 {
            output.push(' ');
        }
        if criterion.reverse {
            output.push_str("REVERSE ");
        }
        output.push_str(criterion.key.as_str());
    }
    output.push(')');
    Ok(output)
}

fn validate_search_criteria(criteria: &str, context: &str) -> Result<()> {
    validate_protocol_fragment(criteria, context)
}

fn sort_command(
    command: &str,
    criteria: &[SortCriterion],
    charset: &Charset,
    search_criteria: &str,
) -> Result<String> {
    validate_search_criteria(
        search_criteria,
        "SORT search criteria must be valid single-line ASCII protocol text",
    )?;
    Ok(format!(
        "{command} {} {} {search_criteria}",
        sort_criteria_wire(criteria)?,
        charset_wire(charset)?
    ))
}

fn validate_thread_algorithm(algorithm: &ThreadAlgorithm) -> Result<()> {
    validate_atom(
        algorithm.as_str(),
        "threading algorithms must be non-empty IMAP atoms",
    )
}

fn thread_command(
    command: &str,
    algorithm: &ThreadAlgorithm,
    charset: &Charset,
    search_criteria: &str,
) -> Result<String> {
    validate_thread_algorithm(algorithm)?;
    validate_search_criteria(
        search_criteria,
        "THREAD search criteria must be valid single-line ASCII protocol text",
    )?;
    Ok(format!(
        "{command} {} {} {search_criteria}",
        algorithm.as_str(),
        charset_wire(charset)?
    ))
}

pub fn sort(
    criteria: &[SortCriterion],
    charset: &Charset,
    search_criteria: &str,
) -> Result<String> {
    sort_command("SORT", criteria, charset, search_criteria)
}

pub fn uid_sort(
    criteria: &[SortCriterion],
    charset: &Charset,
    search_criteria: &str,
) -> Result<String> {
    sort_command("UID SORT", criteria, charset, search_criteria)
}

pub fn thread(
    algorithm: &ThreadAlgorithm,
    charset: &Charset,
    search_criteria: &str,
) -> Result<String> {
    thread_command("THREAD", algorithm, charset, search_criteria)
}

pub fn uid_thread(
    algorithm: &ThreadAlgorithm,
    charset: &Charset,
    search_criteria: &str,
) -> Result<String> {
    thread_command("UID THREAD", algorithm, charset, search_criteria)
}

pub fn search(criteria: &str) -> Result<String> {
    validate_protocol_fragment(
        criteria,
        "SEARCH criteria must be valid single-line ASCII protocol text",
    )?;
    Ok(format!("SEARCH {criteria}"))
}

pub fn uid_search(criteria: &str) -> Result<String> {
    validate_protocol_fragment(
        criteria,
        "UID SEARCH criteria must be valid single-line ASCII protocol text",
    )?;
    Ok(format!("UID SEARCH {criteria}"))
}

pub fn fetch(sequence: &SequenceSet, items: &str) -> Result<String> {
    validate_protocol_fragment(
        items,
        "FETCH items must be valid single-line ASCII protocol text",
    )?;
    Ok(format!("FETCH {} {items}", sequence.as_str()))
}

pub fn uid_fetch(sequence: &SequenceSet, items: &str) -> Result<String> {
    validate_protocol_fragment(
        items,
        "UID FETCH items must be valid single-line ASCII protocol text",
    )?;
    Ok(format!("UID FETCH {} {items}", sequence.as_str()))
}

pub fn fetch_changedsince(sequence: &SequenceSet, items: &str, modseq: u64) -> Result<String> {
    validate_protocol_fragment(
        items,
        "FETCH items must be valid single-line ASCII protocol text",
    )?;
    validate_modseq(modseq, "CHANGEDSINCE mod-sequence")?;
    Ok(format!(
        "FETCH {} {items} (CHANGEDSINCE {modseq})",
        sequence.as_str()
    ))
}

pub fn uid_fetch_changedsince(
    sequence: &SequenceSet,
    items: &str,
    modseq: u64,
    vanished: bool,
) -> Result<String> {
    validate_protocol_fragment(
        items,
        "UID FETCH items must be valid single-line ASCII protocol text",
    )?;
    validate_modseq(modseq, "CHANGEDSINCE mod-sequence")?;
    let vanished = if vanished { " VANISHED" } else { "" };
    Ok(format!(
        "UID FETCH {} {items} (CHANGEDSINCE {modseq}{vanished})",
        sequence.as_str()
    ))
}

pub fn store(sequence: &SequenceSet, operation: &str, flags: &[&str]) -> Result<String> {
    store_command("STORE", sequence, operation, flags)
}

pub fn uid_store(sequence: &SequenceSet, operation: &str, flags: &[&str]) -> Result<String> {
    store_command("UID STORE", sequence, operation, flags)
}

pub fn store_unchangedsince(
    sequence: &SequenceSet,
    modseq: u64,
    operation: &str,
    flags: &[&str],
) -> Result<String> {
    conditional_store_command("STORE", sequence, modseq, operation, flags)
}

pub fn uid_store_unchangedsince(
    sequence: &SequenceSet,
    modseq: u64,
    operation: &str,
    flags: &[&str],
) -> Result<String> {
    conditional_store_command("UID STORE", sequence, modseq, operation, flags)
}

pub fn uid_expunge(sequence: &SequenceSet) -> Result<String> {
    Ok(format!("UID EXPUNGE {}", sequence.as_str()))
}

pub fn copy(sequence: &SequenceSet, mailbox: &str) -> Result<String> {
    Ok(format!(
        "COPY {} {}",
        sequence.as_str(),
        quote_astring(mailbox)?
    ))
}

pub fn uid_copy(sequence: &SequenceSet, mailbox: &str) -> Result<String> {
    Ok(format!(
        "UID COPY {} {}",
        sequence.as_str(),
        quote_astring(mailbox)?
    ))
}

pub fn move_messages(sequence: &SequenceSet, mailbox: &str) -> Result<String> {
    Ok(format!(
        "MOVE {} {}",
        sequence.as_str(),
        quote_astring(mailbox)?
    ))
}

pub fn uid_move(sequence: &SequenceSet, mailbox: &str) -> Result<String> {
    Ok(format!(
        "UID MOVE {} {}",
        sequence.as_str(),
        quote_astring(mailbox)?
    ))
}
