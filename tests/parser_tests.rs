use imap_rs::limits::ProtocolLimits;
use imap_rs::parser::{parse_response, parse_response_with_limits};
use imap_rs::response::{Response, UntaggedResponse};
use imap_rs::types::{
    BodyDisposition, BodyFields, BodyLanguage, BodyPartKind, BodyStructure, ESearch, Envelope,
    EnvelopeAddress, FetchItem, FetchPartial, FetchResponse, Flag, ID_MAX_FIELD_OCTETS,
    ID_MAX_FIELDS, ID_MAX_VALUE_OCTETS, IdField, IdParameters, LegacySearch, ListExtendedItem,
    MailboxInfo, MailboxStatus, MultipartExtension, NamespaceDescription, NamespaceExtension,
    NamespaceResponse, Quota, QuotaResource, QuotaResourceName, QuotaRoot, ResponseCode,
    SequenceSet, SinglePartBody, SinglePartExtension, SortResult, Status, ThreadBranch, Value,
    Vanished,
};
use pretty_assertions::assert_eq;

fn parse(input: &str) -> Response {
    parse_response(input.as_bytes()).expect(input)
}

fn untagged(input: &str) -> UntaggedResponse {
    match parse(input) {
        Response::Untagged(response) => response,
        other => panic!("expected untagged response, got {other:?}"),
    }
}

fn tagged_code(input: &str) -> ResponseCode {
    match parse(input) {
        Response::Tagged {
            code: Some(code), ..
        } => code,
        other => panic!("expected tagged response with a response code, got {other:?}"),
    }
}

fn sequence_set(value: &str) -> Option<SequenceSet> {
    Some(SequenceSet::parse(value).expect("valid test sequence-set"))
}

fn branch(members: &[u32], nested: Vec<ThreadBranch>) -> ThreadBranch {
    ThreadBranch {
        members: members.to_vec(),
        nested,
    }
}

fn atom(value: &str) -> Value {
    Value::Atom(value.to_owned())
}

fn quoted(value: &str) -> Value {
    Value::Quoted(value.to_owned())
}

fn number(value: u64) -> Value {
    Value::Number(value)
}

fn list(values: Vec<Value>) -> Value {
    Value::List(values)
}

fn text_body_structure(lines: u64) -> BodyStructure {
    BodyStructure::SinglePart(SinglePartBody {
        media_type: b"TEXT".to_vec(),
        media_subtype: b"PLAIN".to_vec(),
        fields: BodyFields {
            parameters: Some(vec![(b"CHARSET".to_vec(), b"US-ASCII".to_vec())]),
            id: None,
            description: None,
            encoding: b"7BIT".to_vec(),
            octets: 1152,
        },
        kind: BodyPartKind::Text { lines },
        extension: None,
    })
}

fn literal_response(prefix: &str, literal: &[u8], suffix: &str) -> Vec<u8> {
    let mut input = Vec::new();
    input.extend_from_slice(prefix.as_bytes());
    input.extend_from_slice(format!("{{{}}}\r\n", literal.len()).as_bytes());
    input.extend_from_slice(literal);
    input.extend_from_slice(suffix.as_bytes());
    input
}

fn literal8_response(prefix: &str, literal: &[u8], suffix: &str) -> Vec<u8> {
    let mut input = Vec::new();
    input.extend_from_slice(prefix.as_bytes());
    input.extend_from_slice(format!("~{{{}}}\r\n", literal.len()).as_bytes());
    input.extend_from_slice(literal);
    input.extend_from_slice(suffix.as_bytes());
    input
}

#[test]
fn parses_tagged_status_without_code() {
    assert_eq!(
        parse("A142 OK SELECT completed\r\n"),
        Response::Tagged {
            tag: "A142".to_owned(),
            status: Status::Ok,
            code: None,
            text: "SELECT completed".to_owned(),
        }
    );

    assert_eq!(
        parse("x BAD Command line invalid\r\n"),
        Response::Tagged {
            tag: "x".to_owned(),
            status: Status::Bad,
            code: None,
            text: "Command line invalid".to_owned(),
        }
    );
}

#[test]
fn parses_tagged_response_codes() {
    let cases = [
        ("A1 OK [ALERT] System shutdown\r\n", ResponseCode::Alert),
        (
            "A1 NO [BADCHARSET (\"UTF-8\" \"UTF-7\")] Charset unsupported\r\n",
            ResponseCode::BadCharset,
        ),
        (
            "A1 NO [PARSE] Could not parse command\r\n",
            ResponseCode::Parse,
        ),
        (
            "A1 OK [READ-ONLY] Mailbox selected read-only\r\n",
            ResponseCode::ReadOnly,
        ),
        (
            "A1 OK [READ-WRITE] Mailbox selected read-write\r\n",
            ResponseCode::ReadWrite,
        ),
        (
            "A1 NO [TRYCREATE] Create the mailbox first\r\n",
            ResponseCode::TryCreate,
        ),
        (
            "A1 NO [OVERQUOTA] Quota exceeded\r\n",
            ResponseCode::OverQuota,
        ),
        (
            "A1 OK [UIDNEXT 4392] Predicted next UID\r\n",
            ResponseCode::UidNext(4392),
        ),
        (
            "A1 OK [UIDVALIDITY 3857529045] UIDs valid\r\n",
            ResponseCode::UidValidity(3857529045),
        ),
        (
            "A1 OK [UNSEEN 17] First unseen\r\n",
            ResponseCode::Unseen(17),
        ),
        (
            "A1 OK [APPENDUID 38505 3955] Append completed\r\n",
            ResponseCode::AppendUid {
                uid_validity: 38505,
                uid: 3955,
            },
        ),
        (
            "A1 OK [APPENDUID 38505 3955:3957] Multiappend completed\r\n",
            ResponseCode::AppendUidSet {
                uid_validity: 38505,
                uid_set: "3955:3957".to_owned(),
            },
        ),
        (
            "A1 OK [APPENDUID 38505 3955,3959:3960] Multiappend completed\r\n",
            ResponseCode::AppendUidSet {
                uid_validity: 38505,
                uid_set: "3955,3959:3960".to_owned(),
            },
        ),
        (
            "A1 OK [COPYUID 38505 304,319:320 3956:3958] Copy completed\r\n",
            ResponseCode::CopyUid {
                uid_validity: 38505,
                source_uids: "304,319:320".to_owned(),
                destination_uids: "3956:3958".to_owned(),
            },
        ),
        (
            "A1 NO [UIDNOTSTICKY] UIDs not persistent\r\n",
            ResponseCode::UidNotSticky,
        ),
        ("A1 OK [CLOSED] Mailbox closed\r\n", ResponseCode::Closed),
        (
            "A1 OK [HIGHESTMODSEQ 715194045007] Highest modification sequence\r\n",
            ResponseCode::HighestModSeq(715194045007),
        ),
        (
            "A1 OK [NOMODSEQ] No mod sequences\r\n",
            ResponseCode::NoModSeq,
        ),
        (
            "A1 NO [MODIFIED 2,4:7] Conditional store failed\r\n",
            ResponseCode::Modified("2,4:7".to_owned()),
        ),
    ];

    for (input, expected) in cases {
        assert_eq!(tagged_code(input), expected, "input: {input}");
    }
}

#[test]
fn parses_capability_and_permanentflags_response_codes() {
    assert_eq!(
        tagged_code("A1 OK [CAPABILITY IMAP4rev1 STARTTLS AUTH=PLAIN UIDPLUS] Capabilities\r\n"),
        ResponseCode::Capability(vec![
            "IMAP4rev1".to_owned(),
            "STARTTLS".to_owned(),
            "AUTH=PLAIN".to_owned(),
            "UIDPLUS".to_owned(),
        ])
    );

    assert_eq!(
        tagged_code("A1 OK [PERMANENTFLAGS (\\Deleted \\Seen custom \\*)] Flags permitted\r\n"),
        ResponseCode::PermanentFlags(vec![
            Flag::Deleted,
            Flag::Seen,
            Flag::Keyword("custom".to_owned()),
            Flag::Keyword("\\*".to_owned()),
        ])
    );
}

#[test]
fn parses_unknown_response_code_without_discarding_data() {
    assert_eq!(
        tagged_code("A1 NO [X-EXPERIMENTAL alpha beta] experimental failure\r\n"),
        ResponseCode::Other {
            atom: "X-EXPERIMENTAL".to_owned(),
            data: Some("alpha beta".to_owned()),
        }
    );
}

#[test]
fn parses_untagged_status_responses() {
    assert_eq!(
        untagged("* PREAUTH [CAPABILITY IMAP4rev2 QRESYNC] Logged in\r\n"),
        UntaggedResponse::Status {
            status: Status::Preauth,
            code: Some(ResponseCode::Capability(vec![
                "IMAP4rev2".to_owned(),
                "QRESYNC".to_owned(),
            ])),
            text: "Logged in".to_owned(),
        }
    );

    assert_eq!(
        untagged("* BYE Server logging out\r\n"),
        UntaggedResponse::Status {
            status: Status::Bye,
            code: None,
            text: "Server logging out".to_owned(),
        }
    );
}

#[test]
fn response_names_and_codes_are_case_insensitive() {
    assert_eq!(
        untagged("* ok [read-write] lowercase response\r\n"),
        UntaggedResponse::Status {
            status: Status::Ok,
            code: Some(ResponseCode::ReadWrite),
            text: "lowercase response".to_owned(),
        }
    );
}

#[test]
fn parses_continuation_response() {
    assert_eq!(
        parse("+ Ready for additional command text\r\n"),
        Response::Continuation {
            text: "Ready for additional command text".to_owned(),
        }
    );

    assert_eq!(
        parse("+ YG==\r\n"),
        Response::Continuation {
            text: "YG==".to_owned(),
        }
    );
}

#[test]
fn parses_capability_and_enabled_responses() {
    assert_eq!(
        untagged("* CAPABILITY IMAP4rev1 STARTTLS AUTH=GSSAPI LOGINDISABLED\r\n"),
        UntaggedResponse::Capability(vec![
            "IMAP4rev1".to_owned(),
            "STARTTLS".to_owned(),
            "AUTH=GSSAPI".to_owned(),
            "LOGINDISABLED".to_owned(),
        ])
    );

    assert_eq!(
        untagged("* ENABLED QRESYNC CONDSTORE\r\n"),
        UntaggedResponse::Enabled(vec!["QRESYNC".to_owned(), "CONDSTORE".to_owned()])
    );

    assert_eq!(untagged("* ENABLED\r\n"), UntaggedResponse::Enabled(vec![]));
}

#[test]
fn parses_id_nil_empty_and_ordered_field_lists() {
    assert_eq!(
        untagged("* ID NIL\r\n"),
        UntaggedResponse::Id(IdParameters::Nil)
    );
    assert_eq!(
        untagged("* id nil\r\n"),
        UntaggedResponse::Id(IdParameters::Nil),
        "response and NIL atoms are case-insensitive"
    );
    assert_eq!(
        untagged("* ID ()\r\n"),
        UntaggedResponse::Id(IdParameters::List(vec![])),
        "the empty parenthesized list is distinct from NIL"
    );

    assert_eq!(
        untagged(
            "* ID (\"version\" \"1.0\" \"name\" \"imap-rs\" \"support-url\" NIL \"empty\" \"\" \"\" \"empty field\")\r\n"
        ),
        UntaggedResponse::Id(IdParameters::List(vec![
            IdField {
                name: b"version".to_vec(),
                value: Some(b"1.0".to_vec()),
            },
            IdField {
                name: b"name".to_vec(),
                value: Some(b"imap-rs".to_vec()),
            },
            IdField {
                name: b"support-url".to_vec(),
                value: None,
            },
            IdField {
                name: b"empty".to_vec(),
                value: Some(vec![]),
            },
            IdField {
                name: vec![],
                value: Some(b"empty field".to_vec()),
            },
        ])),
        "field order and empty strings must be preserved"
    );

    assert_eq!(
        untagged("* ID (\"esc\\\"aped\" \"a\\\"b\\\\c\" \"tab\tbed\" \"é\")\r\n"),
        UntaggedResponse::Id(IdParameters::List(vec![
            IdField {
                name: b"esc\"aped".to_vec(),
                value: Some(b"a\"b\\c".to_vec()),
            },
            IdField {
                name: b"tab\tbed".to_vec(),
                value: Some("é".as_bytes().to_vec()),
            },
        ])),
        "valid quoted escapes, non-CR/LF ASCII controls, and Unicode quoted strings parse"
    );
}

#[test]
fn parses_id_zero_length_literals_as_empty_strings() {
    assert_eq!(
        parse_response(b"* ID ({0}\r\n {0}\r\n)\r\n")
            .expect("zero-length ID literals should parse"),
        Response::Untagged(UntaggedResponse::Id(IdParameters::List(vec![IdField {
            name: vec![],
            value: Some(vec![]),
        },])))
    );
}

#[test]
fn parses_id_literals_preserving_non_utf8_crlf_and_control_octets() {
    let field = [0xff, b'a', 0x80];
    let value = *b"a\r\nb";
    let mut input = b"* ID (".to_vec();
    input.extend_from_slice(b"{3}\r\n");
    input.extend_from_slice(&field);
    input.extend_from_slice(b" {4}\r\n");
    input.extend_from_slice(&value);
    input.extend_from_slice(b" \"second\" {1}\r\n\t)\r\n");

    assert_eq!(
        parse_response(&input).expect("ID literals should parse"),
        Response::Untagged(UntaggedResponse::Id(IdParameters::List(vec![
            IdField {
                name: field.to_vec(),
                value: Some(value.to_vec()),
            },
            IdField {
                name: b"second".to_vec(),
                value: Some(vec![b'\t']),
            },
        ])))
    );
}

#[test]
fn parses_id_rfc2971_boundary_lengths_and_pair_counts() {
    let field = "f".repeat(ID_MAX_FIELD_OCTETS);
    let value = "v".repeat(ID_MAX_VALUE_OCTETS);
    let input = format!("* ID (\"{field}\" \"{value}\")\r\n");
    assert!(
        parse_response(input.as_bytes()).is_ok(),
        "maximum-length field and value must be accepted"
    );

    let pairs = (0..ID_MAX_FIELDS)
        .map(|index| format!("\"f{index}\" \"v\""))
        .collect::<Vec<_>>()
        .join(" ");
    let input = format!("* ID ({pairs})\r\n");
    assert!(
        parse_response(input.as_bytes()).is_ok(),
        "exactly 30 field-value pairs must be accepted"
    );
}

#[test]
fn rejects_id_duplicate_fields_and_rfc2971_limit_violations() {
    for input in [
        "* ID (\"name\" \"one\" \"name\" \"two\")\r\n".to_owned(),
        "* ID (\"name\" \"one\" \"NAME\" \"two\")\r\n".to_owned(),
        format!(
            "* ID (\"{}\" \"v\")\r\n",
            "f".repeat(ID_MAX_FIELD_OCTETS + 1)
        ),
        format!(
            "* ID (\"name\" \"{}\")\r\n",
            "v".repeat(ID_MAX_VALUE_OCTETS + 1)
        ),
    ] {
        assert!(
            parse_response(input.as_bytes()).is_err(),
            "invalid ID input unexpectedly accepted: {input:?}"
        );
    }

    let pairs = (0..=ID_MAX_FIELDS)
        .map(|index| format!("\"f{index}\" \"v\""))
        .collect::<Vec<_>>()
        .join(" ");
    let input = format!("* ID ({pairs})\r\n");
    assert!(
        parse_response(input.as_bytes()).is_err(),
        "31 field-value pairs must be rejected"
    );
}

#[test]
fn rejects_malformed_id_wire_shapes() {
    for input in [
        "* ID\r\n",
        "* ID NIL trailing\r\n",
        "* ID NIL NIL\r\n",
        "* ID  NIL\r\n",
        "* ID (NIL \"x\")\r\n",
        "* ID (name \"x\")\r\n",
        "* ID (\"name\" value)\r\n",
        "* ID (\"name\")\r\n",
        "* ID ((\"name\") \"x\")\r\n",
        "* ID ( \"name\" \"x\")\r\n",
        "* ID (\"name\"  \"x\")\r\n",
        "* ID (\"name\" \"x\"  \"other\" \"y\")\r\n",
        "* ID (\"name\" \"x\" )\r\n",
        "* ID (\"name\" \"x\"\r\n",
        "* ID ()x\r\n",
        "* ID () trailing\r\n",
        "* ID (\"name\" \"x\"))\r\n",
        "* ID (\"unterminated \"x\")\r\n",
        "* ID (\"bad\\qescape\" \"x\")\r\n",
    ] {
        assert!(
            parse_response(input.as_bytes()).is_err(),
            "malformed ID input unexpectedly accepted: {input:?}"
        );
    }

    for input in [
        b"* ID (~{1}\r\na \"x\")\r\n".as_slice(),
        b"* ID (\"name\" ~{1}\r\nx)\r\n".as_slice(),
        b"* ID ({1+}\r\na \"x\")\r\n".as_slice(),
        b"* ID ({1}\r\n\0 \"x\")\r\n".as_slice(),
        b"* ID (\"name\" \"\xff\")\r\n".as_slice(),
    ] {
        assert!(
            parse_response(input).is_err(),
            "invalid ID string encoding unexpectedly accepted: {input:?}"
        );
    }
}

#[test]
fn parses_list_response_with_quoted_name_and_escapes() {
    assert_eq!(
        untagged("* LIST (\\HasNoChildren \\Archive) \"/\" \"INBOX/Archive\"\r\n"),
        UntaggedResponse::List(MailboxInfo {
            attributes: vec!["\\HasNoChildren".to_owned(), "\\Archive".to_owned()],
            delimiter: Some('/'),
            name: "INBOX/Archive".to_owned(),
            ..MailboxInfo::default()
        })
    );

    assert_eq!(
        untagged("* LIST () NIL \"a \\\"quoted\\\" \\\\ box\"\r\n"),
        UntaggedResponse::List(MailboxInfo {
            attributes: vec![],
            delimiter: None,
            name: "a \"quoted\" \\ box".to_owned(),
            ..MailboxInfo::default()
        })
    );
}

#[test]
fn parses_lsub_response_without_extended_metadata() {
    assert_eq!(
        untagged("* LSUB (\\HasNoChildren) \"/\" \"INBOX/Archive\"\r\n"),
        UntaggedResponse::Lsub(MailboxInfo {
            attributes: vec!["\\HasNoChildren".to_owned()],
            delimiter: Some('/'),
            name: "INBOX/Archive".to_owned(),
            ..MailboxInfo::default()
        })
    );
    assert!(parse_response(b"* LSUB () NIL \"INBOX\" (OLDNAME (\"OLD\"))\r\n").is_err());
}

#[test]
fn parses_list_response_with_literal_mailbox_name() {
    let input = literal_response("* LIST () NIL ", b"INBOX", "\r\n");
    assert_eq!(
        parse_response(&input).unwrap(),
        Response::Untagged(UntaggedResponse::List(MailboxInfo {
            attributes: vec![],
            delimiter: None,
            name: "INBOX".to_owned(),
            ..MailboxInfo::default()
        }))
    );
}

#[test]
fn parses_numeric_atoms_as_astring_mailbox_names() {
    assert_eq!(
        untagged("* LIST () \"/\" 123\r\n"),
        UntaggedResponse::List(MailboxInfo {
            attributes: vec![],
            delimiter: Some('/'),
            name: "123".to_owned(),
            ..MailboxInfo::default()
        })
    );

    assert_eq!(
        untagged("* LIST () \"/\" 00123\r\n"),
        UntaggedResponse::List(MailboxInfo {
            attributes: vec![],
            delimiter: Some('/'),
            name: "00123".to_owned(),
            ..MailboxInfo::default()
        })
    );

    assert_eq!(
        untagged("* LIST () \"/\" NIL\r\n"),
        UntaggedResponse::List(MailboxInfo {
            attributes: vec![],
            delimiter: Some('/'),
            name: "NIL".to_owned(),
            ..MailboxInfo::default()
        })
    );

    assert_eq!(
        untagged("* STATUS 123 (MESSAGES 1)\r\n"),
        UntaggedResponse::MailboxStatus(MailboxStatus {
            messages: Some(1),
            ..MailboxStatus::default()
        })
    );
}

#[test]
fn parses_extended_list_suffix_as_typed_metadata() {
    assert_eq!(
        untagged("* LIST (\\Subscribed) \".\" INBOX (\"OLDNAME\" (\"Old Inbox\"))\r\n"),
        UntaggedResponse::List(MailboxInfo {
            attributes: vec!["\\Subscribed".to_owned()],
            delimiter: Some('.'),
            name: "INBOX".to_owned(),
            extended: vec![ListExtendedItem::OldName("Old Inbox".to_owned())],
        })
    );
}

#[test]
fn parses_childinfo_and_unknown_extended_list_metadata() {
    let response = untagged(
        "* LIST () \"/\" INBOX (CHILDINFO (\"SUBSCRIBED\" \"vendor.example-important\") X-NESTED (alpha (\"beta\" 1:3)) X-NUMBER 42 X-SEQUENCE 1:4)\r\n",
    );
    let UntaggedResponse::List(info) = response else {
        panic!("expected LIST response");
    };
    assert_eq!(
        info.extended,
        vec![
            ListExtendedItem::ChildInfo(vec![
                "SUBSCRIBED".to_owned(),
                "vendor.example-important".to_owned(),
            ]),
            ListExtendedItem::Other {
                tag: "X-NESTED".to_owned(),
                value: Value::List(vec![
                    atom("alpha"),
                    Value::List(vec![quoted("beta"), atom("1:3")]),
                ]),
            },
            ListExtendedItem::Other {
                tag: "X-NUMBER".to_owned(),
                value: number(42),
            },
            ListExtendedItem::Other {
                tag: "X-SEQUENCE".to_owned(),
                value: atom("1:4"),
            },
        ]
    );
}

#[test]
fn parses_extended_list_result_and_auxiliary_status_response() {
    assert_eq!(
        untagged(
            "* LIST (\\Subscribed \\HasChildren) \"/\" \"INBOX\" (CHILDINFO (\"SUBSCRIBED\"))\r\n"
        ),
        UntaggedResponse::List(MailboxInfo {
            attributes: vec!["\\Subscribed".to_owned(), "\\HasChildren".to_owned()],
            delimiter: Some('/'),
            name: "INBOX".to_owned(),
            extended: vec![ListExtendedItem::ChildInfo(vec!["SUBSCRIBED".to_owned(),])],
        })
    );
    assert_eq!(
        untagged("* STATUS \"INBOX\" (MESSAGES 4 UNSEEN 1)\r\n"),
        UntaggedResponse::MailboxStatus(MailboxStatus {
            messages: Some(4),
            unseen: Some(1),
            ..MailboxStatus::default()
        })
    );
}

#[test]
fn accepts_empty_extended_list_suffix() {
    let UntaggedResponse::List(info) = untagged("* LIST () NIL INBOX ()\r\n") else {
        panic!("expected LIST response");
    };
    assert!(info.extended.is_empty());
}

#[test]
fn rejects_malformed_extended_list_metadata() {
    for input in [
        "* LIST () NIL INBOX (OLDNAME)\r\n",
        "* LIST () NIL INBOX (OLDNAME (\"one\" \"two\"))\r\n",
        "* LIST () NIL INBOX (CHILDINFO ())\r\n",
        "* LIST () NIL INBOX (CHILDINFO (SUBSCRIBED))\r\n",
        "* LIST () NIL INBOX (X-TEST abc)\r\n",
        "* LIST () NIL INBOX (\"BAD TAG\" (value))\r\n",
        "* LIST () NIL INBOX (X-TEST (()))\r\n",
    ] {
        assert!(
            parse_response(input.as_bytes()).is_err(),
            "input unexpectedly accepted: {input:?}"
        );
    }

    for input in [
        b"* LIST () NIL INBOX (X-TEST ~{1}\r\nA)\r\n".as_slice(),
        b"* LIST () NIL INBOX (X-TEST (~{1}\r\nA))\r\n".as_slice(),
    ] {
        assert!(
            parse_response(input).is_err(),
            "literal8 input unexpectedly accepted: {input:?}"
        );
    }
}

#[test]
fn parses_namespace_response_as_typed_namespaces() {
    assert_eq!(
        untagged("* NAMESPACE ((\"\" \"/\")) NIL ((\"#shared/\" \"/\"))\r\n"),
        UntaggedResponse::Namespace(NamespaceResponse {
            personal: vec![NamespaceDescription {
                prefix: "".to_owned(),
                delimiter: Some('/'),
                extensions: vec![],
            }],
            other_users: vec![],
            shared: vec![NamespaceDescription {
                prefix: "#shared/".to_owned(),
                delimiter: Some('/'),
                extensions: vec![],
            }],
        })
    );

    assert_eq!(
        untagged("* NAMESPACE NIL NIL NIL\r\n"),
        UntaggedResponse::Namespace(NamespaceResponse::default())
    );
}

#[test]
fn parses_multiple_namespaces_nil_delimiters_and_extensions() {
    assert_eq!(
        untagged(
            "* NAMESPACE ((\"\" \"/\" \"X-EXT\" (\"one\" \"two\"))(\"#user/\" NIL)) NIL NIL\r\n"
        ),
        UntaggedResponse::Namespace(NamespaceResponse {
            personal: vec![
                NamespaceDescription {
                    prefix: "".to_owned(),
                    delimiter: Some('/'),
                    extensions: vec![NamespaceExtension {
                        name: "X-EXT".to_owned(),
                        values: vec!["one".to_owned(), "two".to_owned()],
                    }],
                },
                NamespaceDescription {
                    prefix: "#user/".to_owned(),
                    delimiter: None,
                    extensions: vec![],
                },
            ],
            other_users: vec![],
            shared: vec![],
        })
    );
}

#[test]
fn parses_namespace_literal_prefix_and_rejects_literal8() {
    let input = literal_response("* NAMESPACE ((", b"#u/", " \"/\")) NIL NIL\r\n");
    assert_eq!(
        parse_response(&input).expect("literal NAMESPACE prefix should parse"),
        Response::Untagged(UntaggedResponse::Namespace(NamespaceResponse {
            personal: vec![NamespaceDescription {
                prefix: "#u/".to_owned(),
                delimiter: Some('/'),
                extensions: vec![],
            }],
            other_users: vec![],
            shared: vec![],
        }))
    );

    assert!(
        parse_response(b"* NAMESPACE ((~{3}\r\nabc \"/\")) NIL NIL\r\n").is_err(),
        "literal8 is not valid in a NAMESPACE string"
    );
}

#[test]
fn rejects_malformed_namespace_structure() {
    for input in [
        "* NAMESPACE (() NIL NIL\r\n",
        "* NAMESPACE (()) NIL NIL\r\n",
        "* NAMESPACE ((INBOX \"/\")) NIL NIL\r\n",
        "* NAMESPACE ((\"\" \"//\")) NIL NIL\r\n",
        "* NAMESPACE ((\"\" \"/\" \"X-EXT\" ())) NIL NIL\r\n",
        "* NAMESPACE NIL NIL\r\n",
        "* NAMESPACE NIL NIL NIL trailing\r\n",
    ] {
        assert!(
            parse_response(input.as_bytes()).is_err(),
            "malformed NAMESPACE should be rejected: {input}"
        );
    }
}

#[test]
fn parses_status_response_including_rev2_items() {
    assert_eq!(
        untagged(
            "* STATUS INBOX (MESSAGES 231 RECENT 4 UIDNEXT 44292 UIDVALIDITY 3857529045 UNSEEN 17 DELETED 2 DELETED-STORAGE 8192 SIZE 123456 HIGHESTMODSEQ 123456789 MAILBOXID (M123456))\r\n"
        ),
        UntaggedResponse::MailboxStatus(MailboxStatus {
            messages: Some(231),
            recent: Some(4),
            uid_next: Some(44292),
            uid_validity: Some(3857529045),
            unseen: Some(17),
            deleted: Some(2),
            deleted_storage: Some(8192),
            size: Some(123456),
            highest_modseq: Some(123456789),
            modseq_supported: Some(true),
        })
    );
}

#[test]
fn parses_quota_response_with_multiple_and_unknown_resources() {
    assert_eq!(
        untagged(
            "* QUOTA \"#user/alice\" (STORAGE 54 111 MESSAGE 42 1000 MAILBOX 3 20 ANNOTATION-STORAGE 0 99 X-Vendor_Res 7 9)\r\n"
        ),
        UntaggedResponse::Quota(Quota {
            root: "#user/alice".to_owned(),
            resources: vec![
                QuotaResource {
                    name: QuotaResourceName::Storage,
                    usage: 54,
                    limit: 111,
                },
                QuotaResource {
                    name: QuotaResourceName::Message,
                    usage: 42,
                    limit: 1000,
                },
                QuotaResource {
                    name: QuotaResourceName::Mailbox,
                    usage: 3,
                    limit: 20,
                },
                QuotaResource {
                    name: QuotaResourceName::AnnotationStorage,
                    usage: 0,
                    limit: 99,
                },
                QuotaResource {
                    name: QuotaResourceName::Extension("X-Vendor_Res".to_owned()),
                    usage: 7,
                    limit: 9,
                },
            ],
        })
    );

    assert_eq!(
        untagged("* QUOTA root (storage 1 2)\r\n"),
        UntaggedResponse::Quota(Quota {
            root: "root".to_owned(),
            resources: vec![QuotaResource {
                name: QuotaResourceName::Storage,
                usage: 1,
                limit: 2,
            }],
        })
    );
}

#[test]
fn parses_empty_quota_roots_and_empty_resource_lists() {
    assert_eq!(
        untagged("* QUOTA \"\" ()\r\n"),
        UntaggedResponse::Quota(Quota {
            root: String::new(),
            resources: vec![],
        })
    );
    assert_eq!(
        untagged("* QUOTAROOT INBOX\r\n"),
        UntaggedResponse::QuotaRoot(QuotaRoot {
            mailbox: "INBOX".to_owned(),
            roots: vec![],
        })
    );
}

#[test]
fn parses_quotaroot_response_with_multiple_roots() {
    assert_eq!(
        untagged("* QUOTAROOT INBOX \"\" \"#user/alice\" !partition/sda4\r\n"),
        UntaggedResponse::QuotaRoot(QuotaRoot {
            mailbox: "INBOX".to_owned(),
            roots: vec![
                String::new(),
                "#user/alice".to_owned(),
                "!partition/sda4".to_owned(),
            ],
        })
    );
}

#[test]
fn quota_numbers_accept_maximum_63_bit_and_reject_above_maximum() {
    const MAX_NUMBER64: u64 = 9_223_372_036_854_775_807;
    let max = MAX_NUMBER64.to_string();
    let too_large = (u128::from(MAX_NUMBER64) + 1).to_string();

    assert_eq!(
        untagged(&format!("* QUOTA root (STORAGE {max} {max})\r\n")),
        UntaggedResponse::Quota(Quota {
            root: "root".to_owned(),
            resources: vec![QuotaResource {
                name: QuotaResourceName::Storage,
                usage: MAX_NUMBER64,
                limit: MAX_NUMBER64,
            }],
        })
    );

    for input in [
        format!("* QUOTA root (STORAGE {too_large} 1)\r\n"),
        format!("* QUOTA root (STORAGE 1 {too_large})\r\n"),
    ] {
        assert!(
            parse_response(input.as_bytes()).is_err(),
            "quota number should exceed the 63-bit bound: {input}"
        );
    }
}

#[test]
fn rejects_malformed_quota_lists() {
    for input in [
        "* QUOTA \"\"\r\n",
        "* QUOTA \"\" STORAGE 1 2)\r\n",
        "* QUOTA \"\" (STORAGE 1)\r\n",
        "* QUOTA \"\" (STORAGE 1 2 3)\r\n",
        "* QUOTA \"\" (STORAGE one 2)\r\n",
        "* QUOTA \"\" (STORAGE 1 two)\r\n",
        "* QUOTA \"\" ( )\r\n",
        "* QUOTA \"\" ( STORAGE 1 2)\r\n",
        "* QUOTA \"\" (STORAGE 1 2 )\r\n",
        "* QUOTA \"\" (STORAGE  1 2)\r\n",
        "* QUOTA \"\" (STORAGE 1 2  MESSAGE 3 4)\r\n",
        "* QUOTA \"\" (BAD%RESOURCE 1 2)\r\n",
        "* QUOTA \"\" (STORAGE 1 2\r\n",
        "* QUOTA \"\" (STORAGE 1 2))\r\n",
        "* QUOTA \"\" ((STORAGE 1 2))\r\n",
    ] {
        assert!(
            parse_response(input.as_bytes()).is_err(),
            "malformed QUOTA input unexpectedly accepted: {input:?}"
        );
    }
}

#[test]
fn rejects_malformed_quotaroot_structure() {
    for input in [
        "* QUOTAROOT\r\n",
        "* QUOTAROOT INBOX \r\n",
        "* QUOTAROOT INBOX  \r\n",
        "* QUOTAROOT INBOX ~{1}\r\na\r\n",
    ] {
        assert!(
            parse_response(input.as_bytes()).is_err(),
            "malformed QUOTAROOT input unexpectedly accepted: {input:?}"
        );
    }
}

#[test]
fn parses_flags_exists_recent_and_expunge() {
    assert_eq!(
        untagged("* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft custom $MDNSent)\r\n"),
        UntaggedResponse::Flags(vec![
            Flag::Answered,
            Flag::Flagged,
            Flag::Deleted,
            Flag::Seen,
            Flag::Draft,
            Flag::Keyword("custom".to_owned()),
            Flag::Keyword("$MDNSent".to_owned()),
        ])
    );
    assert_eq!(untagged("* 23 EXISTS\r\n"), UntaggedResponse::Exists(23));
    assert_eq!(untagged("* 5 RECENT\r\n"), UntaggedResponse::Recent(5));
    assert_eq!(untagged("* 11 EXPUNGE\r\n"), UntaggedResponse::Expunge(11));
}

#[test]
fn parses_search_empty_search_and_esearch() {
    assert_eq!(
        untagged("* SEARCH 2 84 882\r\n"),
        UntaggedResponse::Search(LegacySearch {
            numbers: vec![2, 84, 882],
            modseq: None,
        })
    );
    assert_eq!(
        untagged("* SEARCH\r\n"),
        UntaggedResponse::Search(LegacySearch::default())
    );
    assert_eq!(
        untagged("* SEARCH 2 84 (MODSEQ 12345)\r\n"),
        UntaggedResponse::Search(LegacySearch {
            numbers: vec![2, 84],
            modseq: Some(12345),
        })
    );

    assert_eq!(
        untagged("* ESEARCH (TAG \"A282\") UID MIN 2 MAX 5 ALL 2,4:5 MODSEQ 1236 COUNT 3\r\n"),
        UntaggedResponse::ESearch(ESearch {
            tag: Some("A282".to_owned()),
            uid: true,
            min: Some(2),
            max: Some(5),
            all: sequence_set("2,4:5"),
            modseq: Some(1236),
            count: Some(3),
        })
    );

    assert_eq!(
        untagged("* ESEARCH ALL 5:4 COUNT 2\r\n"),
        UntaggedResponse::ESearch(ESearch {
            all: sequence_set("5:4"),
            count: Some(2),
            ..ESearch::default()
        })
    );
}

#[test]
fn parses_sort_empty_results_and_condstore_modseq() {
    assert_eq!(
        untagged("* SORT 2 3 6\r\n"),
        UntaggedResponse::Sort(SortResult {
            numbers: vec![2, 3, 6],
            modseq: None,
        })
    );
    assert_eq!(
        untagged("* SORT\r\n"),
        UntaggedResponse::Sort(SortResult::default())
    );
    assert_eq!(
        untagged("* SORT 2 84 (MODSEQ 12345)\r\n"),
        UntaggedResponse::Sort(SortResult {
            numbers: vec![2, 84],
            modseq: Some(12345),
        })
    );
    assert_eq!(
        untagged("* SORT 4294967295 (MODSEQ 9223372036854775807)\r\n"),
        UntaggedResponse::Sort(SortResult {
            numbers: vec![4294967295],
            modseq: Some(9223372036854775807),
        })
    );
}

#[test]
fn rejects_malformed_sort_numbers_and_modseq_suffixes() {
    for input in [
        "* SORT 0\r\n",
        "* SORT 4294967296\r\n",
        "* SORT 01\r\n",
        "* SORT 1x\r\n",
        "* SORT \r\n",
        "* SORT 1 \r\n",
        "* SORT (MODSEQ 1)\r\n",
        "* SORT 1 (X 2)\r\n",
        "* SORT 1 (MODSEQ 0)\r\n",
        "* SORT 1 (MODSEQ 9223372036854775808)\r\n",
        "* SORT 1 (MODSEQ 2) 3\r\n",
        "* SORT 1 (MODSEQ 2) (MODSEQ 3)\r\n",
        "* SORT 1 ( MODSEQ 2)\r\n",
        "* SORT 1 (MODSEQ 2 )\r\n",
    ] {
        assert!(
            parse_response(input.as_bytes()).is_err(),
            "malformed SORT response should be rejected: {input}"
        );
    }
}

#[test]
fn parses_rfc5256_thread_examples_into_typed_branches() {
    assert_eq!(
        untagged("* THREAD (2)(3 6 (4 23)(44 7 96))\r\n"),
        UntaggedResponse::Thread(vec![
            branch(&[2], vec![]),
            branch(
                &[3, 6],
                vec![branch(&[4, 23], vec![]), branch(&[44, 7, 96], vec![])],
            ),
        ])
    );

    assert_eq!(
        untagged("* THREAD ((3)(5))\r\n"),
        UntaggedResponse::Thread(vec![branch(
            &[],
            vec![branch(&[3], vec![]), branch(&[5], vec![])],
        )])
    );

    assert_eq!(
        untagged(
            "* THREAD (166)(167)(174 (175)(176)(178)(181)(180))(194 195)(196 (197)(198))(200 202)(206 207)\r\n"
        ),
        UntaggedResponse::Thread(vec![
            branch(&[166], vec![]),
            branch(&[167], vec![]),
            branch(
                &[174],
                vec![
                    branch(&[175], vec![]),
                    branch(&[176], vec![]),
                    branch(&[178], vec![]),
                    branch(&[181], vec![]),
                    branch(&[180], vec![]),
                ],
            ),
            branch(&[194, 195], vec![]),
            branch(&[196], vec![branch(&[197], vec![]), branch(&[198], vec![])],),
            branch(&[200, 202], vec![]),
            branch(&[206, 207], vec![]),
        ])
    );
}

#[test]
fn parses_empty_and_deeply_nested_thread_results() {
    assert_eq!(
        untagged("* THREAD\r\n"),
        UntaggedResponse::Thread(Vec::new())
    );

    assert_eq!(
        untagged("* THREAD (3 (4 (7)(8))(5 6))\r\n"),
        UntaggedResponse::Thread(vec![branch(
            &[3],
            vec![
                branch(&[4], vec![branch(&[7], vec![]), branch(&[8], vec![])],),
                branch(&[5, 6], vec![]),
            ],
        )])
    );

    fn nested_thread(depth: usize) -> String {
        if depth == 0 {
            "(1)".to_owned()
        } else {
            format!("({}{})", nested_thread(depth - 1), "(2)")
        }
    }

    let accepted = format!("* THREAD {}\r\n", nested_thread(100));
    assert!(
        parse_response(accepted.as_bytes()).is_ok(),
        "THREAD nesting at the parser limit should be accepted"
    );
    let rejected = format!("* THREAD {}\r\n", nested_thread(101));
    assert!(
        parse_response(rejected.as_bytes()).is_err(),
        "THREAD nesting beyond the parser limit should be rejected"
    );
}

#[test]
fn rejects_malformed_thread_nesting_spacing_and_numbers() {
    for input in [
        "* THREAD \r\n",
        "* THREAD 3\r\n",
        "* THREAD ()\r\n",
        "* THREAD (())\r\n",
        "* THREAD ((3))\r\n",
        "* THREAD (3 (4))\r\n",
        "* THREAD (3 (4)(5) 6)\r\n",
        "* THREAD (3 (4)(5)\r\n",
        "* THREAD (3) (4)\r\n",
        "* THREAD (3)garbage\r\n",
        "* THREAD (0)\r\n",
        "* THREAD (3 0)\r\n",
        "* THREAD (4294967296)\r\n",
        "* THREAD (01)\r\n",
        "* THREAD (3  4)\r\n",
        "* THREAD ((3)(5) 6)\r\n",
    ] {
        assert!(
            parse_response(input.as_bytes()).is_err(),
            "malformed THREAD response should be rejected: {input}"
        );
    }
}

#[test]
fn parses_numeric_esearch_tag_and_single_item_sequence_set_as_text() {
    assert_eq!(
        untagged("* ESEARCH UID COUNT 1 ALL 5\r\n"),
        UntaggedResponse::ESearch(ESearch {
            uid: true,
            all: sequence_set("5"),
            count: Some(1),
            ..ESearch::default()
        })
    );

    assert_eq!(
        untagged("* ESEARCH (TAG 123) COUNT 0\r\n"),
        UntaggedResponse::ESearch(ESearch {
            tag: Some("123".to_owned()),
            count: Some(0),
            ..ESearch::default()
        })
    );

    assert_eq!(
        untagged("* ESEARCH (TAG 00123) COUNT 01 ALL 5\r\n"),
        UntaggedResponse::ESearch(ESearch {
            tag: Some("00123".to_owned()),
            all: sequence_set("5"),
            count: Some(1),
            ..ESearch::default()
        })
    );
}

#[test]
fn parses_vanished_with_and_without_earlier_modifier() {
    assert_eq!(
        untagged("* VANISHED 4:7,9\r\n"),
        UntaggedResponse::Vanished(Vanished {
            earlier: false,
            uids: sequence_set("4:7,9").unwrap(),
        })
    );
    assert_eq!(
        untagged("* VANISHED (EARLIER) 4:7,9\r\n"),
        UntaggedResponse::Vanished(Vanished {
            earlier: true,
            uids: sequence_set("4:7,9").unwrap(),
        })
    );
}

#[test]
fn parses_fetch_uid_flags_internaldate_and_size() {
    assert_eq!(
        untagged(
            "* 1 FETCH (UID 4827313 FLAGS (\\Seen \\Answered) INTERNALDATE \"17-Jul-1996 02:44:25 -0700\" RFC822.SIZE 44827)\r\n"
        ),
        UntaggedResponse::Fetch(FetchResponse {
            sequence_number: 1,
            items: vec![
                FetchItem::Uid(4827313),
                FetchItem::Flags(vec![Flag::Seen, Flag::Answered]),
                FetchItem::InternalDate("17-Jul-1996 02:44:25 -0700".to_owned()),
                FetchItem::Size(44827),
            ],
        })
    );
}

#[test]
fn parses_fetch_envelope_as_typed_fields() {
    let expected_envelope = Envelope {
        date: Some(b"Wed, 17 Jul 1996 02:23:25 -0700".to_vec()),
        subject: Some(b"IMAP4rev1 WG mtg summary and minutes".to_vec()),
        from: vec![EnvelopeAddress {
            name: Some(b"Terry Gray".to_vec()),
            adl: None,
            mailbox: Some(b"gray".to_vec()),
            host: Some(b"cac.washington.edu".to_vec()),
        }],
        sender: vec![],
        reply_to: vec![],
        to: vec![],
        cc: vec![],
        bcc: vec![],
        in_reply_to: None,
        message_id: Some(b"<B27397-0100000@cac.washington.edu>".to_vec()),
    };

    assert_eq!(
        untagged(
            "* 2 FETCH (ENVELOPE (\"Wed, 17 Jul 1996 02:23:25 -0700\" \"IMAP4rev1 WG mtg summary and minutes\" ((\"Terry Gray\" NIL \"gray\" \"cac.washington.edu\")) NIL NIL NIL NIL NIL NIL \"<B27397-0100000@cac.washington.edu>\"))\r\n"
        ),
        UntaggedResponse::Fetch(FetchResponse {
            sequence_number: 2,
            items: vec![FetchItem::Envelope(expected_envelope)],
        })
    );
}

#[test]
fn rejects_malformed_envelope_structure() {
    for input in [
        "* 1 FETCH (ENVELOPE NIL)\r\n",
        "* 1 FETCH (ENVELOPE (NIL NIL))\r\n",
        "* 1 FETCH (ENVELOPE (NIL NIL () NIL NIL NIL NIL NIL NIL NIL))\r\n",
        "* 1 FETCH (ENVELOPE (NIL NIL ((NIL NIL NIL)) NIL NIL NIL NIL NIL NIL NIL))\r\n",
        "* 1 FETCH (ENVELOPE (123 NIL NIL NIL NIL NIL NIL NIL NIL NIL))\r\n",
    ] {
        assert!(
            parse_response(input.as_bytes()).is_err(),
            "malformed ENVELOPE should be rejected: {input}"
        );
    }
}

#[test]
fn parses_bodystructure_and_rev1_bare_body_as_typed_structures() {
    let structure = text_body_structure(23);

    assert_eq!(
        untagged(
            "* 2 FETCH (BODYSTRUCTURE (\"TEXT\" \"PLAIN\" (\"CHARSET\" \"US-ASCII\") NIL NIL \"7BIT\" 1152 23))\r\n"
        ),
        UntaggedResponse::Fetch(FetchResponse {
            sequence_number: 2,
            items: vec![FetchItem::BodyStructure(structure.clone())],
        })
    );

    assert_eq!(
        untagged(
            "* 9 FETCH (BODY (\"TEXT\" \"PLAIN\" (\"CHARSET\" \"US-ASCII\") NIL NIL \"7BIT\" 1152 23))\r\n"
        ),
        UntaggedResponse::Fetch(FetchResponse {
            sequence_number: 9,
            items: vec![FetchItem::BodyStructure(structure)],
        })
    );
}

#[test]
fn parses_multipart_bodystructure_with_extension_data() {
    let response = untagged(
        "* 3 FETCH (BODYSTRUCTURE ((\"TEXT\" \"PLAIN\" NIL NIL NIL \"7BIT\" 10 1) (\"APPLICATION\" \"PDF\" NIL NIL NIL \"BASE64\" 100) \"MIXED\" (\"BOUNDARY\" \"abc\") (\"ATTACHMENT\" (\"FILENAME\" \"x\")) (\"en\" \"fr\") \"location\" \"future\"))\r\n",
    );
    let UntaggedResponse::Fetch(fetch) = response else {
        panic!("expected FETCH response");
    };
    let Some(FetchItem::BodyStructure(BodyStructure::Multipart(multipart))) = fetch.items.first()
    else {
        panic!("expected multipart BODYSTRUCTURE");
    };
    assert_eq!(multipart.parts.len(), 2);
    assert_eq!(multipart.media_subtype, b"MIXED".to_vec());
    assert_eq!(
        multipart.extension,
        Some(Box::new(MultipartExtension {
            parameters: Some(vec![(b"BOUNDARY".to_vec(), b"abc".to_vec())]),
            data: imap_rs::types::BodyExtensionData {
                disposition: Some(BodyDisposition::Value {
                    disposition_type: b"ATTACHMENT".to_vec(),
                    parameters: Some(vec![(b"FILENAME".to_vec(), b"x".to_vec())]),
                }),
                language: Some(BodyLanguage::List(vec![b"en".to_vec(), b"fr".to_vec()])),
                location: Some(Some(b"location".to_vec())),
                extensions: vec![quoted("future")],
            },
        }))
    );
}

#[test]
fn parses_message_bodystructure_recursively() {
    let response = untagged(
        "* 4 FETCH (BODYSTRUCTURE (\"MESSAGE\" \"RFC822\" NIL NIL NIL \"7BIT\" 24 (NIL NIL NIL NIL NIL NIL NIL NIL NIL NIL) (\"TEXT\" \"PLAIN\" NIL NIL NIL \"7BIT\" 5 1) 2 \"md5\"))\r\n",
    );
    let UntaggedResponse::Fetch(fetch) = response else {
        panic!("expected FETCH response");
    };
    let Some(FetchItem::BodyStructure(BodyStructure::SinglePart(part))) = fetch.items.first()
    else {
        panic!("expected single-part BODYSTRUCTURE");
    };
    assert_eq!(part.media_type, b"MESSAGE".to_vec());
    assert_eq!(part.media_subtype, b"RFC822".to_vec());
    let BodyPartKind::Message(message) = &part.kind else {
        panic!("expected message body kind");
    };
    assert_eq!(message.envelope, Envelope::default());
    assert_eq!(message.lines, 2);
    assert!(matches!(
        message.body.as_ref(),
        BodyStructure::SinglePart(SinglePartBody {
            kind: BodyPartKind::Text { lines: 1 },
            ..
        })
    ));
    assert_eq!(
        part.extension,
        Some(Box::new(SinglePartExtension {
            md5: Some(b"md5".to_vec()),
            data: Default::default(),
        }))
    );
}

#[test]
fn parses_message_global_as_embedded_or_rev1_basic_by_shape() {
    let embedded = untagged(
        "* 4 FETCH (BODYSTRUCTURE (\"MESSAGE\" \"GLOBAL\" NIL NIL NIL \"BINARY\" 30 (NIL NIL NIL NIL NIL NIL NIL NIL NIL NIL) (\"TEXT\" \"PLAIN\" NIL NIL NIL \"7BIT\" 5 1) 2))\r\n",
    );
    let UntaggedResponse::Fetch(fetch) = embedded else {
        panic!("expected FETCH response");
    };
    let Some(FetchItem::BodyStructure(BodyStructure::SinglePart(part))) = fetch.items.first()
    else {
        panic!("expected single-part BODYSTRUCTURE");
    };
    assert!(matches!(part.kind, BodyPartKind::Message(_)));

    let basic = untagged(
        "* 4 FETCH (BODYSTRUCTURE (\"MESSAGE\" \"GLOBAL\" NIL NIL NIL \"BINARY\" 4294967296 \"md5\"))\r\n",
    );
    let UntaggedResponse::Fetch(fetch) = basic else {
        panic!("expected FETCH response");
    };
    let Some(FetchItem::BodyStructure(BodyStructure::SinglePart(part))) = fetch.items.first()
    else {
        panic!("expected single-part BODYSTRUCTURE");
    };
    assert_eq!(part.kind, BodyPartKind::Basic);
    assert_eq!(part.fields.octets, 4_294_967_296);
    assert_eq!(
        part.extension,
        Some(Box::new(SinglePartExtension {
            md5: Some(b"md5".to_vec()),
            data: Default::default(),
        }))
    );
}

#[test]
fn preserves_non_utf8_literals_inside_bodystructure() {
    let mut input =
        b"* 1 FETCH (BODYSTRUCTURE (\"APPLICATION\" \"OCTET-STREAM\" (\"NAME\" {3}\r\n".to_vec();
    input.extend_from_slice(&[0xff, 0xfe, b'a']);
    input.extend_from_slice(b") NIL NIL \"BINARY\" 1))\r\n");
    let response = parse_response(&input).unwrap();
    let Response::Untagged(UntaggedResponse::Fetch(fetch)) = response else {
        panic!("expected FETCH response");
    };
    let Some(FetchItem::BodyStructure(BodyStructure::SinglePart(part))) = fetch.items.first()
    else {
        panic!("expected single-part BODYSTRUCTURE");
    };
    assert_eq!(
        part.fields.parameters,
        Some(vec![(b"NAME".to_vec(), vec![0xff, 0xfe, b'a'])])
    );
}

#[test]
fn rejects_malformed_bodystructure() {
    for input in [
        "* 1 FETCH (BODYSTRUCTURE ())\r\n",
        "* 1 FETCH (BODYSTRUCTURE (TEXT \"PLAIN\" NIL NIL NIL \"7BIT\" 1 1))\r\n",
        "* 1 FETCH (BODYSTRUCTURE (\"TEXT\" \"PLAIN\" NIL NIL NIL \"7BIT\" 1))\r\n",
        "* 1 FETCH (BODYSTRUCTURE (\"TEXT\" \"PLAIN\" (\"CHARSET\") NIL NIL \"7BIT\" 1 1))\r\n",
        "* 1 FETCH (BODY (\"TEXT\" \"PLAIN\" NIL NIL NIL \"7BIT\" 1 1 \"md5\"))\r\n",
        "* 1 FETCH (BODY ((\"TEXT\" \"PLAIN\" NIL NIL NIL \"7BIT\" 1 1 \"md5\") \"MIXED\"))\r\n",
        "* 1 FETCH (BODYSTRUCTURE ((\"TEXT\" \"PLAIN\" NIL NIL NIL \"7BIT\" 1 1)))\r\n",
        "* 1 FETCH (BODYSTRUCTURE (\"APPLICATION\" \"PDF\" NIL NIL NIL \"BASE64\" 1 \"md5\" NIL NIL NIL ATOM))\r\n",
    ] {
        assert!(
            parse_response(input.as_bytes()).is_err(),
            "malformed BODYSTRUCTURE should be rejected: {input}"
        );
    }
}

#[test]
fn parses_fetch_body_section_literal_exactly() {
    let payload = b"Subject: literal test\r\nwith embedded CRLF\r\n";
    let input = literal_response("* 3 FETCH (BODY[HEADER] ", payload, ")\r\n");
    assert_eq!(
        parse_response(&input).unwrap(),
        Response::Untagged(UntaggedResponse::Fetch(FetchResponse {
            sequence_number: 3,
            items: vec![FetchItem::Body {
                section: Some("HEADER".to_owned()),
                data: Some(payload.to_vec()),
            }],
        }))
    );
}

#[test]
fn preserves_non_nul_char8_octets_in_ordinary_literals() {
    let payload = [0xff, b'a', 0x7f, b'\r', b'\n', 0x80, 0x01];
    let input = literal_response("* 3 FETCH (BODY[1] ", &payload, ")\r\n");
    assert_eq!(
        parse_response(&input).unwrap(),
        Response::Untagged(UntaggedResponse::Fetch(FetchResponse {
            sequence_number: 3,
            items: vec![FetchItem::Body {
                section: Some("1".to_owned()),
                data: Some(payload.to_vec()),
            }],
        }))
    );
}

#[test]
fn parses_rev2_literal8_binary_response() {
    let payload = [0xff, 0x00, b'x'];
    let mut input = b"* 2 FETCH (BINARY[1] ~{3}\r\n".to_vec();
    input.extend_from_slice(&payload);
    input.extend_from_slice(b")\r\n");
    assert_eq!(
        parse_response(&input).unwrap(),
        Response::Untagged(UntaggedResponse::Fetch(FetchResponse {
            sequence_number: 2,
            items: vec![FetchItem::Binary {
                section: Some("1".to_owned()),
                data: Some(payload.to_vec()),
            }],
        }))
    );
}

#[test]
fn ordinary_literals_accept_every_non_nul_char8_and_literal8_accepts_every_octet() {
    let char8_payload: Vec<u8> = (1_u8..=u8::MAX).collect();
    let input = literal_response("* 3 FETCH (BODY[1] ", &char8_payload, ")\r\n");
    assert_eq!(
        parse_response(&input).unwrap(),
        Response::Untagged(UntaggedResponse::Fetch(FetchResponse {
            sequence_number: 3,
            items: vec![FetchItem::Body {
                section: Some("1".to_owned()),
                data: Some(char8_payload),
            }],
        }))
    );

    let binary_payload: Vec<u8> = (0_u8..=u8::MAX).collect();
    let input = literal8_response("* 3 FETCH (BINARY[1] ", &binary_payload, ")\r\n");
    assert_eq!(
        parse_response(&input).unwrap(),
        Response::Untagged(UntaggedResponse::Fetch(FetchResponse {
            sequence_number: 3,
            items: vec![FetchItem::Binary {
                section: Some("1".to_owned()),
                data: Some(binary_payload),
            }],
        }))
    );
}

#[test]
fn rejects_nul_in_ordinary_literals_and_literal8_outside_binary() {
    for payload in [&[0_u8][..], &[b'a', 0, b'b'][..]] {
        let body_input = literal_response("* 3 FETCH (BODY[1] ", payload, ")\r\n");
        assert!(
            parse_response(&body_input).is_err(),
            "ordinary BODY literal containing NUL must be rejected"
        );

        let mailbox_input = literal_response("* LIST () NIL ", payload, "\r\n");
        assert!(
            parse_response(&mailbox_input).is_err(),
            "ordinary mailbox-name literal containing NUL must be rejected"
        );
    }

    let body_literal8 = literal8_response("* 3 FETCH (BODY[1] ", &[0], ")\r\n");
    assert!(
        parse_response(&body_literal8).is_err(),
        "literal8 is not part of the nstring syntax used by BODY"
    );
}

#[test]
fn distinguishes_literal8_in_generic_values() {
    let payload = [0, 1, 0xff];
    let input = literal8_response("* X-BINARY ", &payload, "\r\n");
    let response = parse_response(&input).unwrap();
    let Response::Untagged(UntaggedResponse::Other {
        data: Some(value), ..
    }) = response
    else {
        panic!("expected unknown extension response with parsed data");
    };
    assert_eq!(value, Value::Literal8(payload.to_vec()));
    assert!(value.is_literal8());
    assert_eq!(value.as_bytes(), Some(&payload[..]));
}

#[test]
fn parses_nil_empty_body_binary_and_modseq_items() {
    assert_eq!(
        untagged("* 4 FETCH (BODY[] NIL MODSEQ (123456789))\r\n"),
        UntaggedResponse::Fetch(FetchResponse {
            sequence_number: 4,
            items: vec![
                FetchItem::Body {
                    section: None,
                    data: None,
                },
                FetchItem::ModSeq(123456789),
            ],
        })
    );

    let input = literal_response("* 4 FETCH (BINARY[2] ", b"abc", ")\r\n");
    assert_eq!(
        parse_response(&input).unwrap(),
        Response::Untagged(UntaggedResponse::Fetch(FetchResponse {
            sequence_number: 4,
            items: vec![FetchItem::Binary {
                section: Some("2".to_owned()),
                data: Some(b"abc".to_vec()),
            }],
        }))
    );

    assert_eq!(
        parse_response(b"* 4 FETCH (BODY[] {0}\r\n)\r\n").unwrap(),
        Response::Untagged(UntaggedResponse::Fetch(FetchResponse {
            sequence_number: 4,
            items: vec![FetchItem::Body {
                section: None,
                data: Some(vec![]),
            }],
        }))
    );
}

#[test]
fn parses_header_fields_section_and_preserves_partial_ranges() {
    assert_eq!(
        untagged(
            "* 5 FETCH (BODY[HEADER.FIELDS (DATE FROM)] \"Date: x\" BODY[1]<0.4> \"abcd\" BODY[1.2.MIME] NIL BINARY.PEEK[2]<7> NIL)\r\n"
        ),
        UntaggedResponse::Fetch(FetchResponse {
            sequence_number: 5,
            items: vec![
                FetchItem::Body {
                    section: Some("HEADER.FIELDS (DATE FROM)".to_owned()),
                    data: Some(b"Date: x".to_vec()),
                },
                FetchItem::Partial {
                    item: Box::new(FetchItem::Body {
                        section: Some("1".to_owned()),
                        data: Some(b"abcd".to_vec()),
                    }),
                    partial: FetchPartial {
                        origin: 0,
                        length: Some(4),
                    },
                },
                FetchItem::Body {
                    section: Some("1.2.MIME".to_owned()),
                    data: None,
                },
                FetchItem::Partial {
                    item: Box::new(FetchItem::Binary {
                        section: Some("2".to_owned()),
                        data: None,
                    }),
                    partial: FetchPartial {
                        origin: 7,
                        length: None,
                    },
                },
            ],
        })
    );
}

#[test]
fn maps_rev1_rfc822_items_to_body_items() {
    assert_eq!(
        untagged("* 6 FETCH (RFC822 \"message\" RFC822.HEADER NIL RFC822.TEXT \"text\")\r\n"),
        UntaggedResponse::Fetch(FetchResponse {
            sequence_number: 6,
            items: vec![
                FetchItem::Body {
                    section: None,
                    data: Some(b"message".to_vec()),
                },
                FetchItem::Body {
                    section: Some("HEADER".to_owned()),
                    data: None,
                },
                FetchItem::Body {
                    section: Some("TEXT".to_owned()),
                    data: Some(b"text".to_vec()),
                },
            ],
        })
    );
}

#[test]
fn preserves_unknown_fetch_items_as_raw_values() {
    assert_eq!(
        untagged("* 8 FETCH (EMAILID (M123456) THREADID (T987) X-GM-MSGID 123456789)\r\n"),
        UntaggedResponse::Fetch(FetchResponse {
            sequence_number: 8,
            items: vec![
                FetchItem::Raw {
                    name: "EMAILID".to_owned(),
                    value: list(vec![atom("M123456")]),
                },
                FetchItem::Raw {
                    name: "THREADID".to_owned(),
                    value: list(vec![atom("T987")]),
                },
                FetchItem::Raw {
                    name: "X-GM-MSGID".to_owned(),
                    value: number(123456789),
                },
            ],
        })
    );
}

#[test]
fn preserves_unknown_untagged_extension_response() {
    assert_eq!(
        untagged("* XLIST (\\HasNoChildren) \"/\" INBOX\r\n"),
        UntaggedResponse::Other {
            name: "XLIST".to_owned(),
            data: Some(list(vec![
                list(vec![atom("\\HasNoChildren")]),
                quoted("/"),
                atom("INBOX"),
            ])),
            raw: "XLIST (\\HasNoChildren) \"/\" INBOX".to_owned(),
        }
    );
}

#[test]
fn preserves_unknown_numeric_extension_response_with_complete_raw_payload() {
    assert_eq!(
        untagged("* 42 XFOO bar\r\n"),
        UntaggedResponse::Other {
            name: "XFOO".to_owned(),
            data: Some(atom("bar")),
            raw: "42 XFOO bar".to_owned(),
        }
    );
}

#[test]
fn preserves_unknown_extension_literals_in_data_and_raw_text() {
    let input = literal_response("* X-BINARY ", b"abc", "\r\n");
    assert_eq!(
        parse_response(&input).unwrap(),
        Response::Untagged(UntaggedResponse::Other {
            name: "X-BINARY".to_owned(),
            data: Some(Value::Literal(b"abc".to_vec())),
            raw: "X-BINARY {3}\r\nabc".to_owned(),
        })
    );
}

#[test]
fn rejects_missing_final_crlf() {
    assert!(parse_response(b"A1 OK done").is_err());
    assert!(parse_response(b"").is_err());
}

#[test]
fn rejects_malformed_status_and_response_code() {
    assert!(parse_response(b"A1 MAYBE not a status\r\n").is_err());
    assert!(parse_response(b"A+1 OK invalid tag\r\n").is_err());
    assert!(parse_response(b"A1 OK\r\n").is_err());
    assert!(parse_response(b"+missing-required-space\r\n").is_err());
    assert!(parse_response(b"A1 PREAUTH invalid tagged status\r\n").is_err());
    assert!(parse_response(b"A1 BYE invalid tagged status\r\n").is_err());
    assert!(parse_response(b"A1 OK [ALERT missing close\r\n").is_err());
    assert!(parse_response(b"A1 OK [UIDNEXT not-a-number] bad\r\n").is_err());
    assert!(parse_response(b"A1 NO [BADCHARSET UTF-8] malformed charset list\r\n").is_err());
}

#[test]
fn rejects_malformed_quoted_strings() {
    assert!(parse_response(b"* LIST () \"/\" \"unterminated\r\n").is_err());
    assert!(parse_response(b"* LIST () \"/\" \"bad\\q escape\"\r\n").is_err());
}

#[test]
fn rejects_unterminated_lists_and_truncated_literals() {
    assert!(parse_response(b"* FLAGS (\\Seen\r\n").is_err());
    assert!(parse_response(b"* 1 FETCH (BODY[] {5}\r\nabc)\r\n").is_err());
    assert!(parse_response(b"* 1 FETCH (BODY[] {3+}\r\nabc)\r\n").is_err());
    assert!(parse_response(b"* LIST () NIL {x}\r\nINBOX\r\n").is_err());
}

#[test]
fn rejects_invalid_numbers_and_trailing_data() {
    assert!(parse_response(b"* SEARCH 1 x\r\n").is_err());
    assert!(parse_response(b"* SEARCH 0\r\n").is_err());
    assert!(parse_response(b"* 0 FETCH (UID 1)\r\n").is_err());
    assert!(parse_response(b"* 1 FETCH (UID 0)\r\n").is_err());
    assert!(parse_response(b"A1 OK [UIDNEXT 0] invalid zero\r\n").is_err());
    assert!(parse_response(b"A1 OK [UIDNEXT 01] invalid leading zero\r\n").is_err());
    assert!(parse_response(b"A1 OK [COPYUID 1 * 2] invalid uid-set\r\n").is_err());
    assert!(parse_response(b"A1 OK [APPENDUID 1 *] invalid uid-set\r\n").is_err());
    assert!(parse_response(b"A1 OK [APPENDUID 1 2:*] invalid uid-set\r\n").is_err());
    assert!(parse_response(b"A1 OK [APPENDUID 1 02:3] invalid uid-set\r\n").is_err());
    assert!(parse_response(b"* 23 EXISTS trailing\r\n").is_err());
    assert!(parse_response(b"* STATUS INBOX (MESSAGES no)\r\n").is_err());
    assert!(parse_response(b"* STATUS INBOX (UIDVALIDITY 0)\r\n").is_err());
    assert!(parse_response(b"* VANISHED 1:*\r\n").is_err());
    assert!(parse_response(b"* VANISHED (EARLIER) nope\r\n").is_err());
}

#[test]
fn rejects_zero_and_leading_zeroes_where_nz_number_is_required() {
    // MODSEQ uses 1*DIGIT rather than nz-number: leading zeroes are legal
    // when the numeric value is positive.
    assert!(matches!(
        parse_response(b"* 1 FETCH (MODSEQ (01))\r\n"),
        Ok(Response::Untagged(_))
    ));
    let inputs: &[&[u8]] = &[
        b"* SEARCH 01\r\n",
        b"* 01 FETCH (UID 1)\r\n",
        b"* 01 EXPUNGE\r\n",
        b"* 1 FETCH (UID 01)\r\n",
        b"* 1 FETCH (MODSEQ (0))\r\n",
        b"* 1 FETCH (BODY[1]<0.0> NIL)\r\n",
        b"* 1 FETCH (BODY[1]<0.01> NIL)\r\n",
        b"* STATUS INBOX (UIDNEXT 0)\r\n",
        b"* STATUS INBOX (UIDNEXT 01)\r\n",
        b"* STATUS INBOX (UIDVALIDITY 0)\r\n",
        b"* STATUS INBOX (UIDVALIDITY 01)\r\n",
        b"* ESEARCH MIN 0 COUNT 1\r\n",
        b"* ESEARCH MIN 01 COUNT 1\r\n",
        b"* ESEARCH MAX 0 COUNT 1\r\n",
        b"* ESEARCH MAX 01 COUNT 1\r\n",
        b"* ESEARCH ALL 0 COUNT 1\r\n",
        b"* ESEARCH ALL 01 COUNT 1\r\n",
        b"* ESEARCH ALL 1:02 COUNT 1\r\n",
        b"* ESEARCH ALL 1,,2 COUNT 2\r\n",
        b"* ESEARCH ALL 1:2:3 COUNT 2\r\n",
        b"* ESEARCH ALL 4294967296 COUNT 1\r\n",
        b"* ESEARCH ALL 1:$ COUNT 2\r\n",
        b"* ESEARCH ALL $ COUNT 1\r\n",
    ];

    for input in inputs {
        assert!(
            parse_response(input).is_err(),
            "input should be rejected: {}",
            String::from_utf8_lossy(input)
        );
    }
}

#[test]
fn accepts_leading_zeroes_where_plain_number_is_required() {
    assert_eq!(
        untagged("* STATUS INBOX (MESSAGES 01 SIZE 0002)\r\n"),
        UntaggedResponse::MailboxStatus(MailboxStatus {
            messages: Some(1),
            size: Some(2),
            ..MailboxStatus::default()
        })
    );
    assert_eq!(
        untagged("* ESEARCH COUNT 01 ALL 5\r\n"),
        UntaggedResponse::ESearch(ESearch {
            all: sequence_set("5"),
            count: Some(1),
            ..ESearch::default()
        })
    );
    assert_eq!(untagged("* 01 EXISTS\r\n"), UntaggedResponse::Exists(1));
}

#[test]
fn rejects_malformed_fetch_structure() {
    assert!(parse_response(b"* 1 FETCH (UID 12\r\n").is_err());
    assert!(parse_response(b"* 1 FETCH (BODY[HEADER \"unterminated\")\r\n").is_err());
    assert!(parse_response(b"* 1 FETCH (BINARY NIL)\r\n").is_err());
    assert!(parse_response(b"* 1 FETCH ()\r\n").is_err());
    assert!(parse_response(b"* 1 FETCH (UID[1] 12)\r\n").is_err());
    assert!(parse_response(b"* 1 FETCH (BODY[1]<.> NIL)\r\n").is_err());
    assert!(parse_response(b"* 1 FETCH (BODY[0] NIL)\r\n").is_err());
    assert!(parse_response(b"* 1 FETCH (BODY[MIME] NIL)\r\n").is_err());
    assert!(parse_response(b"* 1 FETCH (BINARY[HEADER] NIL)\r\n").is_err());
}

#[test]
fn esearch_all_preserves_wildcard_endpoints_compactly() {
    let Response::Untagged(UntaggedResponse::ESearch(esearch)) =
        parse_response(b"* ESEARCH ALL 1:* COUNT 2\r\n")
            .expect("wildcard ESEARCH ALL should parse compactly")
    else {
        panic!("expected ESEARCH response");
    };
    let all = esearch.all.expect("ALL should be present");
    assert!(all.contains_star());
    assert_eq!(all.as_str(), "1:*");
    assert_eq!(esearch.count, Some(2));
}

#[test]
fn parses_bare_esearch_for_empty_extended_results() {
    assert_eq!(
        untagged("* ESEARCH (TAG \"A1\")\r\n"),
        UntaggedResponse::ESearch(ESearch {
            tag: Some("A1".to_owned()),
            ..ESearch::default()
        })
    );
    assert_eq!(
        untagged("* ESEARCH UID\r\n"),
        UntaggedResponse::ESearch(ESearch {
            uid: true,
            ..ESearch::default()
        })
    );
}

#[test]
fn number64_accepts_maximum_and_rejects_above_maximum() {
    const MAX_NUMBER64: u64 = 9_223_372_036_854_775_807;
    let max = MAX_NUMBER64.to_string();
    let too_large = (u128::from(MAX_NUMBER64) + 1).to_string();

    assert_eq!(
        tagged_code(&format!("A1 OK [HIGHESTMODSEQ {max}] done\r\n")),
        ResponseCode::HighestModSeq(MAX_NUMBER64)
    );
    assert_eq!(
        untagged(&format!("* STATUS INBOX (SIZE {max})\r\n")),
        UntaggedResponse::MailboxStatus(MailboxStatus {
            size: Some(MAX_NUMBER64),
            ..MailboxStatus::default()
        })
    );
    assert_eq!(
        untagged(&format!(
            "* 1 FETCH (RFC822.SIZE {max} MODSEQ ({max}) X-NUMBER {max})\r\n"
        )),
        UntaggedResponse::Fetch(FetchResponse {
            sequence_number: 1,
            items: vec![
                FetchItem::Size(MAX_NUMBER64),
                FetchItem::ModSeq(MAX_NUMBER64),
                FetchItem::Raw {
                    name: "X-NUMBER".to_owned(),
                    value: number(MAX_NUMBER64),
                },
            ],
        })
    );
    assert_eq!(
        untagged(&format!("* 1 FETCH (BODY[1]<0.{max}> NIL)\r\n")),
        UntaggedResponse::Fetch(FetchResponse {
            sequence_number: 1,
            items: vec![FetchItem::Partial {
                item: Box::new(FetchItem::Body {
                    section: Some("1".to_owned()),
                    data: None,
                }),
                partial: FetchPartial {
                    origin: 0,
                    length: Some(MAX_NUMBER64),
                },
            }],
        })
    );

    let rejected = [
        format!("A1 OK [HIGHESTMODSEQ {too_large}] done\r\n"),
        format!("* STATUS INBOX (SIZE {too_large})\r\n"),
        format!("* 1 FETCH (RFC822.SIZE {too_large})\r\n"),
        format!("* 1 FETCH (MODSEQ ({too_large}))\r\n"),
        format!("* 1 FETCH (BODY[1]<{too_large}> NIL)\r\n"),
        format!("* 1 FETCH (BODY[1]<0.{too_large}> NIL)\r\n"),
        format!("* 1 FETCH (X-NUMBER {too_large})\r\n"),
        format!("* 1 FETCH (BODY[] {{{too_large}}}\r\n)\r\n"),
    ];
    for input in rejected {
        assert!(
            parse_response(input.as_bytes()).is_err(),
            "input should exceed the number64 bound: {input}"
        );
    }
}

#[test]
fn rejects_unbracketed_body_peek_but_accepts_bracketed_peek() {
    assert!(parse_response(b"* 1 FETCH (BODY.PEEK NIL)\r\n").is_err());
    assert!(
        parse_response(b"* 1 FETCH (BODY.PEEK (\"TEXT\" \"PLAIN\" NIL NIL NIL \"7BIT\" 1 1))\r\n")
            .is_err()
    );

    assert_eq!(
        untagged("* 1 FETCH (BODY.PEEK[HEADER] NIL)\r\n"),
        UntaggedResponse::Fetch(FetchResponse {
            sequence_number: 1,
            items: vec![FetchItem::Body {
                section: Some("HEADER".to_owned()),
                data: None,
            }],
        })
    );
}

#[test]
fn esearch_all_is_not_expanded_by_the_parser() {
    let accepted = "* ESEARCH ALL 1:4294967295 COUNT 1\r\n";
    let Response::Untagged(UntaggedResponse::ESearch(esearch)) =
        parse_response(accepted.as_bytes()).expect("huge compact ESEARCH ALL should parse")
    else {
        panic!("expected ESEARCH response");
    };
    let all = esearch.all.expect("ALL should be present");
    assert_eq!(all.as_str(), "1:4294967295");
    assert!(!all.contains_star());

    let no_expansion = ProtocolLimits::default().with_max_expanded_sequence_results(0);
    for input in [
        "* ESEARCH ALL 1 COUNT 1\r\n",
        "* ESEARCH ALL 1:100001 COUNT 100001\r\n",
        "* ESEARCH COUNT 1\r\n",
    ] {
        assert!(
            parse_response_with_limits(input.as_bytes(), no_expansion).is_ok(),
            "parser must not apply expansion limits to compact ESEARCH data: {input}"
        );
    }

    let Response::Untagged(UntaggedResponse::ESearch(esearch)) =
        parse_response(b"* ESEARCH COUNT 1\r\n").expect("COUNT-only ESEARCH should parse")
    else {
        panic!("expected ESEARCH response");
    };
    assert_eq!(esearch.all, None);
    assert_eq!(esearch.count, Some(1));
}

#[test]
fn parse_response_with_limits_enforces_logical_response_size() {
    let limits = ProtocolLimits::default()
        .with_max_logical_response_bytes(16)
        .expect("valid test limit");
    assert!(parse_response_with_limits(b"* OK hi\r\n", limits).is_ok());
    assert!(
        parse_response_with_limits(b"* OK this text is too long\r\n", limits).is_err(),
        "direct parser users must receive the same logical response bound"
    );
}

#[test]
fn protocol_limits_validate_the_logical_response_bound() {
    assert!(ProtocolLimits::new(0, 10).is_err());
    assert!(
        ProtocolLimits::default()
            .with_max_logical_response_bytes(0)
            .is_err()
    );
    assert!(ProtocolLimits::new(2, 0).is_ok());
}

#[test]
fn status_highestmodseq_zero_means_persistent_modseqs_unsupported() {
    let response = untagged("* STATUS INBOX (HIGHESTMODSEQ 0)\r\n");
    let UntaggedResponse::MailboxStatus(status) = response else {
        panic!("expected STATUS response");
    };
    assert_eq!(status.highest_modseq, Some(0));
    assert_eq!(status.modseq_supported, Some(false));

    assert!(parse_response(b"* STATUS INBOX (HIGHESTMODSEQ 00)\r\n").is_err());
    let response = untagged("* STATUS INBOX (HIGHESTMODSEQ 01)\r\n");
    let UntaggedResponse::MailboxStatus(status) = response else {
        panic!("expected STATUS response");
    };
    assert_eq!(status.highest_modseq, Some(1));
    assert_eq!(status.modseq_supported, Some(true));
}

#[test]
fn rejects_nonconforming_list_delimiters_and_attributes() {
    for input in [
        "* LIST (HasNoChildren) \"/\" INBOX\r\n",
        "* LIST (\\Recent) \"/\" INBOX\r\n",
        "* LIST (\\Archive \\archive) \"/\" INBOX\r\n",
        "* LIST () / INBOX\r\n",
        "* LIST () \"//\" INBOX\r\n",
        "* LSUB (HasNoChildren) \"/\" INBOX\r\n",
        "* LSUB () / INBOX\r\n",
    ] {
        assert!(
            parse_response(input.as_bytes()).is_err(),
            "input unexpectedly accepted: {input}"
        );
    }
}
