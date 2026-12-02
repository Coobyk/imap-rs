use imap_rs::auth::{
    base64_encode, oauthbearer_initial_response, plain_sasl_initial_response,
    xoauth2_initial_response,
};
use imap_rs::command;
use imap_rs::{
    Charset, Error, ID_MAX_FIELD_OCTETS, ID_MAX_FIELDS, ID_MAX_VALUE_OCTETS, IdField, IdParameters,
    ListExtendedOption, ListExtendedOptionValue, ListReturnOption, ListSelectOption,
    MAX_QUOTA_VALUE, QResyncSelection, QuotaLimit, QuotaResourceName, SequenceSet, SortCriterion,
    SortKey, StatusItem, ThreadAlgorithm,
};
use pretty_assertions::assert_eq;

fn assert_invalid_input<T: std::fmt::Debug>(result: imap_rs::Result<T>) {
    assert!(
        matches!(result, Err(Error::InvalidInput(_))),
        "expected InvalidInput, got {result:?}"
    );
}

#[test]
fn base64_encode_uses_rfc4648_padding_and_alphabet() {
    let vectors: &[(&[u8], &str)] = &[
        (b"", ""),
        (b"f", "Zg=="),
        (b"fo", "Zm8="),
        (b"foo", "Zm9v"),
        (b"foob", "Zm9vYg=="),
        (b"fooba", "Zm9vYmE="),
        (b"foobar", "Zm9vYmFy"),
        (&[0xfb], "+w=="),
        (&[0xfb, 0xff], "+/8="),
        (&[0xfb, 0xff, 0xfe], "+//+"),
        (&[0x00, 0x10, 0x83, 0x80], "ABCDgA=="),
    ];

    for (input, expected) in vectors {
        assert_eq!(&base64_encode(input), expected, "input: {input:x?}");
    }
}

#[test]
fn plain_sasl_initial_response_encodes_authzid_authcid_and_password() {
    assert_eq!(
        plain_sasl_initial_response(None, "tim", "tanstaaftanstaaf").unwrap(),
        "AHRpbQB0YW5zdGFhZnRhbnN0YWFm"
    );
    assert_eq!(
        plain_sasl_initial_response(Some("admin"), "user", "pass").unwrap(),
        "YWRtaW4AdXNlcgBwYXNz"
    );
}

#[test]
fn plain_sasl_initial_response_preserves_valid_unicode() {
    assert_eq!(
        plain_sasl_initial_response(Some("adminé"), "usér", "pässwörd").unwrap(),
        "YWRtaW7DqQB1c8OpcgBww6Rzc3fDtnJk"
    );
}

#[test]
fn plain_sasl_initial_response_rejects_empty_control_and_crlf_inputs() {
    assert_invalid_input(plain_sasl_initial_response(Some(""), "user", "pass"));
    assert_invalid_input(plain_sasl_initial_response(None, "", "pass"));
    assert_invalid_input(plain_sasl_initial_response(None, "user", ""));

    for bad in [
        "nul\0byte",
        "line\r\nNOOP",
        "line\nNOOP",
        "line\rNOOP",
        "unit\x1fseparator",
        "delete\x7fcharacter",
        "next\u{85}line",
    ] {
        assert_invalid_input(plain_sasl_initial_response(Some(bad), "user", "pass"));
        assert_invalid_input(plain_sasl_initial_response(None, bad, "pass"));
        assert_invalid_input(plain_sasl_initial_response(None, "user", bad));
    }
}

#[test]
fn oauth_initial_responses_use_their_wire_encodings() {
    assert_eq!(
        oauthbearer_initial_response("alice@example.com", "ya29.token").unwrap(),
        "bixhPWFsaWNlQGV4YW1wbGUuY29tLAFhdXRoPUJlYXJlciB5YTI5LnRva2VuAQE="
    );
    assert_eq!(
        xoauth2_initial_response("alice@example.com", "ya29.token").unwrap(),
        "dXNlcj1hbGljZUBleGFtcGxlLmNvbQFhdXRoPUJlYXJlciB5YTI5LnRva2VuAQE="
    );
}

#[test]
fn oauthbearer_escapes_gs2_authzid_and_preserves_unicode() {
    assert_eq!(
        oauthbearer_initial_response("user,name=test", "ya29.token").unwrap(),
        "bixhPXVzZXI9MkNuYW1lPTNEdGVzdCwBYXV0aD1CZWFyZXIgeWEyOS50b2tlbgEB"
    );
    assert_eq!(
        oauthbearer_initial_response("é", "ya29.token").unwrap(),
        "bixhPcOpLAFhdXRoPUJlYXJlciB5YTI5LnRva2VuAQE="
    );
    assert_eq!(
        xoauth2_initial_response("é", "ya29.token").unwrap(),
        "dXNlcj3DqQFhdXRoPUJlYXJlciB5YTI5LnRva2VuAQE="
    );
}

#[test]
fn oauth_initial_responses_accept_rfc6750_bearer_token_edges() {
    for token in ["ya29.token", "abc+def/ghi~jkl-mno_pqr", "abc=", "abc=="] {
        oauthbearer_initial_response("alice@example.com", token).unwrap();
        xoauth2_initial_response("alice@example.com", token).unwrap();
    }
}

#[test]
fn oauth_initial_responses_reject_injection_and_malformed_inputs() {
    for bad_user in [
        "",
        "nul\0byte",
        "line\r\nNOOP",
        "line\nNOOP",
        "line\rNOOP",
        "kvsep\x01injection",
        "unit\x1fseparator",
        "delete\x7fcharacter",
        "next\u{85}line",
    ] {
        assert_invalid_input(oauthbearer_initial_response(bad_user, "ya29.token"));
        assert_invalid_input(xoauth2_initial_response(bad_user, "ya29.token"));
    }

    assert_invalid_input(xoauth2_initial_response("user=name", "ya29.token"));
    oauthbearer_initial_response("user=name", "ya29.token").unwrap();

    for bad_token in [
        "",
        "=",
        "has space",
        "nul\0byte",
        "kvsep\x01injection",
        "line\r\nNOOP",
        "line\nNOOP",
        "line\rNOOP",
        "comma,token",
        "token=inside",
        "unicode-é",
    ] {
        assert_invalid_input(oauthbearer_initial_response("alice@example.com", bad_token));
        assert_invalid_input(xoauth2_initial_response("alice@example.com", bad_token));
    }
}

#[test]
fn quote_astring_quotes_empty_and_plain_strings() {
    assert_eq!(command::quote_astring("").unwrap(), "\"\"");
    assert_eq!(command::quote_astring("INBOX").unwrap(), "\"INBOX\"");
    assert_eq!(
        command::quote_astring("Archive 2026").unwrap(),
        "\"Archive 2026\""
    );
    assert_eq!(
        command::quote_astring("percent% star* brackets[]").unwrap(),
        "\"percent% star* brackets[]\""
    );
}

#[test]
fn quote_astring_escapes_quotes_and_backslashes() {
    assert_eq!(
        command::quote_astring("a\"b\\c").unwrap(),
        "\"a\\\"b\\\\c\""
    );
    assert_eq!(
        command::quote_astring("\\\"\\").unwrap(),
        "\"\\\\\\\"\\\\\""
    );
}

#[test]
fn quote_astring_accepts_rev2_utf8_and_rejects_controls_and_crlf() {
    assert_eq!(
        command::quote_astring("Boîte aux lettres/").unwrap(),
        "\"Boîte aux lettres/\""
    );

    for input in [
        "line\r\nNOOP",
        "line\nNOOP",
        "line\rNOOP",
        "nul\0byte",
        "unit\x1fseparator",
        "delete\x7fcharacter",
        "tab\tcharacter",
    ] {
        assert_invalid_input(command::quote_astring(input));
    }
}

#[test]
fn sequence_sets_accept_numbers_ranges_star_and_lists() {
    for input in [
        "1",
        "*",
        "1:*",
        "*:1",
        "1:4",
        "4:1",
        "*:*",
        "1,2:4,*",
        "4294967295",
        "1,2,3:8,9:*",
    ] {
        command::validate_sequence_set(input).unwrap();
        let parsed = SequenceSet::parse(input).unwrap();
        assert_eq!(parsed.as_str(), input);
    }
}

#[test]
fn sequence_sets_reject_empty_zero_malformed_and_overflowing_input() {
    for input in [
        "",
        ",",
        "1,",
        ",1",
        "1,,2",
        "0",
        "00",
        "01",
        "1:0",
        "1:",
        ":1",
        ":",
        "1::2",
        "1:2:3",
        "**",
        "*1",
        "1a",
        "1 2",
        "-1",
        "+1",
        "4294967296",
        "999999999999999999999999",
        "１",
    ] {
        assert_invalid_input(command::validate_sequence_set(input));
        assert_invalid_input(SequenceSet::parse(input));
    }
}

#[test]
fn login_quotes_credentials_and_rejects_injection() {
    assert_eq!(
        command::login("alice@example.com", "secret").unwrap(),
        "LOGIN \"alice@example.com\" \"secret\""
    );
    assert_eq!(
        command::login("user \"quoted\"", "pass\\word").unwrap(),
        "LOGIN \"user \\\"quoted\\\"\" \"pass\\\\word\""
    );
    assert_invalid_input(command::login("user\r\nA LOGOUT", "password"));
    assert_invalid_input(command::login("user", "password\nB NOOP"));
}

#[test]
fn authenticate_supports_sasl_ir_and_validates_tokens() {
    assert_eq!(
        command::authenticate("PLAIN", None).unwrap(),
        "AUTHENTICATE PLAIN"
    );
    assert_eq!(
        command::authenticate("PLAIN", Some("AHRpbQB0YW5zdGFhZnRhbnN0YWFm")).unwrap(),
        "AUTHENTICATE PLAIN AHRpbQB0YW5zdGFhZnRhbnN0YWFm"
    );
    assert_eq!(
        command::authenticate("XOAUTH2", Some("")).unwrap(),
        "AUTHENTICATE XOAUTH2 ="
    );
    assert_eq!(
        command::authenticate("OAUTHBEARER", Some("AAAA")).unwrap(),
        "AUTHENTICATE OAUTHBEARER AAAA"
    );

    for mechanism in ["", "PLAIN TEXT", "PLA\0IN", "PLA]IN", "PLAIN*"] {
        assert_invalid_input(command::authenticate(mechanism, None));
    }
    for response in ["AAA", "====", "AB=C", "AA==AA==", "not base64", "Zm9v\n"] {
        assert_invalid_input(command::authenticate("PLAIN", Some(response)));
    }
}

#[test]
fn enable_builds_capability_lists_and_validates_atoms() {
    assert_eq!(command::enable(&["IMAP4rev2"]).unwrap(), "ENABLE IMAP4rev2");
    assert_eq!(
        command::enable(&["IMAP4rev2", "CONDSTORE", "AUTH=OAUTHBEARER", "X-EXTENSION"]).unwrap(),
        "ENABLE IMAP4rev2 CONDSTORE AUTH=OAUTHBEARER X-EXTENSION"
    );

    assert_invalid_input(command::enable(&[]));
    for capability in [
        "",
        "IMAP4 rev2",
        "IMAP4rev2\r\nNOOP",
        "IMAP4rev2\nNOOP",
        "IMAP4rev2\0",
        "IMAP4rev2]",
        "IMAP4rev2%",
        "IMAP4rev2*",
        "IMAP4rev2\"",
        "IMAP4rev2\\",
        "IMAP4rev2é",
    ] {
        assert_invalid_input(command::enable(&[capability]));
    }
}

#[test]
fn mailbox_commands_quote_mailbox_names() {
    assert_eq!(command::select("INBOX").unwrap(), "SELECT \"INBOX\"");
    assert_eq!(command::examine("Archive").unwrap(), "EXAMINE \"Archive\"");
    assert_eq!(
        command::list("", "Archive/%").unwrap(),
        "LIST \"\" \"Archive/%\""
    );

    assert_eq!(
        command::examine("Boîte aux lettres").unwrap(),
        "EXAMINE \"Boîte aux lettres\""
    );

    assert_invalid_input(command::select("INBOX\r\nNOOP"));
    assert_invalid_input(command::list("", "Archive\n*"));
}

#[test]
fn mailbox_management_commands_quote_and_validate_mailbox_names() {
    assert_eq!(command::create("Archive").unwrap(), "CREATE \"Archive\"");
    assert_eq!(command::delete("Archive").unwrap(), "DELETE \"Archive\"");
    assert_eq!(
        command::rename("Archive 2025", "Archive 2026").unwrap(),
        "RENAME \"Archive 2025\" \"Archive 2026\""
    );
    assert_eq!(command::subscribe("INBOX").unwrap(), "SUBSCRIBE \"INBOX\"");
    assert_eq!(
        command::unsubscribe("INBOX").unwrap(),
        "UNSUBSCRIBE \"INBOX\""
    );
    assert_eq!(
        command::create("quote \" and slash \\").unwrap(),
        "CREATE \"quote \\\" and slash \\\\\""
    );

    for mailbox in ["INBOX\r\nNOOP", "INBOX\nNOOP", "INBOX\0"] {
        assert_invalid_input(command::create(mailbox));
        assert_invalid_input(command::delete(mailbox));
        assert_invalid_input(command::rename(mailbox, "Archive"));
        assert_invalid_input(command::rename("Archive", mailbox));
        assert_invalid_input(command::subscribe(mailbox));
        assert_invalid_input(command::unsubscribe(mailbox));
    }
}

#[test]
fn no_argument_commands_have_exact_wire_names() {
    assert_eq!(command::namespace(), "NAMESPACE");
    assert_eq!(command::check(), "CHECK");
    assert_eq!(command::close(), "CLOSE");
    assert_eq!(command::unselect(), "UNSELECT");
    assert_eq!(command::expunge(), "EXPUNGE");
}

#[test]
fn lsub_builds_reference_and_pattern_arguments() {
    assert_eq!(command::lsub("", "*").unwrap(), "LSUB \"\" \"*\"");
    assert_eq!(
        command::lsub("Archive", "INBOX/%").unwrap(),
        "LSUB \"Archive\" \"INBOX/%\""
    );
}

#[test]
fn list_extended_serializes_standard_selection_and_return_options() {
    assert_eq!(
        command::list_extended(
            &[
                ListSelectOption::Subscribed,
                ListSelectOption::Remote,
                ListSelectOption::RecursiveMatch,
            ],
            "",
            &["Archive/%", "INBOX"],
            &[
                ListReturnOption::Subscribed,
                ListReturnOption::Children,
                ListReturnOption::Status(vec![
                    StatusItem::Messages,
                    StatusItem::UidNext,
                    StatusItem::Unseen,
                    StatusItem::Deleted,
                    StatusItem::Size,
                    StatusItem::HighestModSeq,
                ]),
            ],
        )
        .unwrap(),
        "LIST (SUBSCRIBED REMOTE RECURSIVEMATCH) \"\" (\"Archive/%\" \"INBOX\") RETURN (SUBSCRIBED CHILDREN STATUS (MESSAGES UIDNEXT UNSEEN DELETED SIZE HIGHESTMODSEQ))"
    );
}

#[test]
fn list_extended_empty_options_still_use_extended_wire_syntax() {
    assert_eq!(
        command::list_extended(&[], "", &["*"], &[]).unwrap(),
        "LIST () \"\" \"*\""
    );
    assert_eq!(
        command::list_extended(&[ListSelectOption::Remote], "Archive", &[""], &[]).unwrap(),
        "LIST (REMOTE) \"Archive\" \"\""
    );
}

#[test]
fn list_extended_serializes_nested_extension_option_values() {
    let selection_extension = ListExtendedOption {
        name: "VENDOR.example-select".to_owned(),
        value: Some(vec![
            ListExtendedOptionValue::AString("alpha".to_owned()),
            ListExtendedOptionValue::List(vec![
                ListExtendedOptionValue::AString("beta gamma".to_owned()),
                ListExtendedOptionValue::AString("1:3".to_owned()),
            ]),
        ]),
    };
    let return_extension = ListExtendedOption {
        name: "X-RETURN".to_owned(),
        value: Some(vec![ListExtendedOptionValue::AString(
            "quoted \"value\" \\ data".to_owned(),
        )]),
    };

    assert_eq!(
        command::list_extended(
            &[
                ListSelectOption::Extension(selection_extension),
                ListSelectOption::RecursiveMatch,
            ],
            "",
            &["*"],
            &[ListReturnOption::Extension(return_extension)],
        )
        .unwrap(),
        "LIST (VENDOR.example-select (\"alpha\" (\"beta gamma\" \"1:3\")) RECURSIVEMATCH) \"\" \"*\" RETURN (X-RETURN (\"quoted \\\"value\\\" \\\\ data\"))"
    );
}

#[test]
fn list_extended_rejects_invalid_recursivematch_and_empty_inputs() {
    for options in [
        vec![ListSelectOption::RecursiveMatch],
        vec![ListSelectOption::Remote, ListSelectOption::RecursiveMatch],
    ] {
        assert_invalid_input(command::list_extended(&options, "", &["*"], &[]));
    }

    command::list_extended(
        &[
            ListSelectOption::Extension(ListExtendedOption {
                name: "X-BASE".to_owned(),
                value: None,
            }),
            ListSelectOption::RecursiveMatch,
        ],
        "",
        &["*"],
        &[],
    )
    .unwrap();

    assert_invalid_input(command::list_extended(
        &[ListSelectOption::Subscribed],
        "",
        &[],
        &[],
    ));
    assert_invalid_input(command::list_extended(
        &[ListSelectOption::Subscribed],
        "",
        &["*"],
        &[ListReturnOption::Status(vec![])],
    ));
    assert_invalid_input(command::list_extended(&[], "", &["Archive\n*"], &[]));
}

#[test]
fn list_extended_rejects_invalid_extension_atoms_and_empty_nested_values() {
    for name in [
        "",
        "has space",
        "open(",
        "close)",
        "brace{",
        "percent%",
        "star*",
        "quote\"",
        "backslash\\",
        "bracket]",
        "unicode-é",
    ] {
        let extension = ListExtendedOption {
            name: name.to_owned(),
            value: None,
        };
        assert_invalid_input(command::list_extended(
            &[ListSelectOption::Extension(extension.clone())],
            "",
            &["*"],
            &[],
        ));
        assert_invalid_input(command::list_extended(
            &[],
            "",
            &["*"],
            &[ListReturnOption::Extension(extension)],
        ));
    }

    for value in [
        Some(vec![]),
        Some(vec![ListExtendedOptionValue::List(vec![])]),
        Some(vec![ListExtendedOptionValue::List(vec![
            ListExtendedOptionValue::AString("ok".to_owned()),
            ListExtendedOptionValue::List(vec![]),
        ])]),
    ] {
        assert_invalid_input(command::list_extended(
            &[ListSelectOption::Extension(ListExtendedOption {
                name: "X-TEST".to_owned(),
                value,
            })],
            "",
            &["*"],
            &[],
        ));
    }
}

fn test_id_field(name: &str, value: Option<&str>) -> IdField {
    IdField {
        name: name.as_bytes().to_vec(),
        value: value.map(|value| value.as_bytes().to_vec()),
    }
}

#[test]
fn id_serializes_nil_empty_and_ordered_field_lists_exactly() {
    assert_eq!(command::id(&IdParameters::Nil).unwrap(), "ID NIL");
    assert_eq!(
        command::id(&IdParameters::List(Vec::new())).unwrap(),
        "ID ()"
    );

    let parameters = IdParameters::list(vec![
        test_id_field("version", Some("1.0")),
        test_id_field("name", Some("imap-rs")),
        IdField::nil_value("support-url").unwrap(),
        test_id_field("empty", Some("")),
        test_id_field("", Some("empty-field-name")),
    ])
    .unwrap();
    assert_eq!(
        command::id(&parameters).unwrap(),
        "ID (\"version\" \"1.0\" \"name\" \"imap-rs\" \"support-url\" NIL \"empty\" \"\" \"\" \"empty-field-name\")"
    );
}

#[test]
fn id_serializes_quoted_escapes_and_enforces_rfc2971_limits() {
    let parameters = IdParameters::list(vec![test_id_field("x\\\"y", Some("a\"b\\c"))]).unwrap();
    assert_eq!(
        command::id(&parameters).unwrap(),
        "ID (\"x\\\\\\\"y\" \"a\\\"b\\\\c\")"
    );

    let max_name = IdParameters::list(vec![IdField {
        name: vec![b'a'; ID_MAX_FIELD_OCTETS],
        value: Some(vec![b'v'; ID_MAX_VALUE_OCTETS]),
    }])
    .unwrap();
    assert!(command::id(&max_name).is_ok());

    for invalid in [
        IdParameters::List(vec![IdField {
            name: vec![b'a'; ID_MAX_FIELD_OCTETS + 1],
            value: Some(b"v".to_vec()),
        }]),
        IdParameters::List(vec![IdField {
            name: b"name".to_vec(),
            value: Some(vec![b'v'; ID_MAX_VALUE_OCTETS + 1]),
        }]),
        IdParameters::List(vec![IdField {
            name: b"bad\0name".to_vec(),
            value: Some(b"v".to_vec()),
        }]),
        IdParameters::List(vec![IdField {
            name: b"name".to_vec(),
            value: Some(b"bad\0value".to_vec()),
        }]),
        IdParameters::List(vec![
            test_id_field("name", Some("one")),
            test_id_field("NAME", Some("two")),
        ]),
    ] {
        assert_invalid_input(command::id(&invalid));
        assert_invalid_input(command::id_serialized(&invalid).map(|_| ()));
    }

    let max_pairs = IdParameters::list(
        (0..ID_MAX_FIELDS)
            .map(|index| test_id_field(&format!("f{index}"), Some("v")))
            .collect(),
    )
    .unwrap();
    assert!(command::id(&max_pairs).is_ok());

    let too_many = IdParameters::List(
        (0..=ID_MAX_FIELDS)
            .map(|index| test_id_field(&format!("f{index}"), Some("v")))
            .collect(),
    );
    assert_invalid_input(command::id(&too_many));
}

#[test]
fn id_serialized_preserves_non_utf8_and_control_octets_as_synchronizing_literals() {
    let non_utf8 = vec![0xff, b'a'];
    let multiline = b"a\r\nb".to_vec();
    let unicode = "é".as_bytes().to_vec();
    let parameters = IdParameters::List(vec![
        IdField {
            name: b"name".to_vec(),
            value: Some(non_utf8.clone()),
        },
        IdField {
            name: b"comment".to_vec(),
            value: Some(multiline.clone()),
        },
        IdField {
            name: unicode.clone(),
            value: Some("unicode field".as_bytes().to_vec()),
        },
    ]);

    let serialized = command::id_serialized(&parameters).unwrap();
    let expected_name = "ID (\"name\" {2}\r\n".as_bytes();
    let expected_middle = " \"comment\" {4}\r\n".as_bytes();
    let expected_unicode_marker = " {2}\r\n".as_bytes();
    let mut expected = Vec::new();
    expected.extend_from_slice(expected_name);
    expected.extend_from_slice(&non_utf8);
    expected.extend_from_slice(expected_middle);
    expected.extend_from_slice(&multiline);
    expected.extend_from_slice(expected_unicode_marker);
    expected.extend_from_slice(&unicode);
    expected.extend_from_slice(b" \"unicode field\")");
    assert_eq!(serialized.bytes(), expected.as_slice());

    let payloads = serialized
        .literal_payloads()
        .iter()
        .map(|range| serialized.bytes()[range.clone()].to_vec())
        .collect::<Vec<_>>();
    assert_eq!(payloads, vec![non_utf8, multiline, unicode]);
    assert_invalid_input(command::id(&parameters));
}

#[test]
fn status_builds_item_lists_and_requires_items() {
    assert_eq!(
        command::status(
            "INBOX",
            &[
                StatusItem::Messages,
                StatusItem::UidNext,
                StatusItem::Unseen,
                StatusItem::Deleted,
                StatusItem::DeletedStorage,
                StatusItem::Size,
                StatusItem::HighestModSeq,
            ],
        )
        .unwrap(),
        "STATUS \"INBOX\" (MESSAGES UIDNEXT UNSEEN DELETED DELETED-STORAGE SIZE HIGHESTMODSEQ)"
    );
    assert_invalid_input(command::status("INBOX", &[]));
}

#[test]
fn quota_commands_are_serialized_exactly() {
    assert_eq!(command::get_quota("").unwrap(), "GETQUOTA \"\"");
    assert_eq!(
        command::get_quota("#user/alice").unwrap(),
        "GETQUOTA \"#user/alice\""
    );
    assert_eq!(
        command::get_quota_root("INBOX").unwrap(),
        "GETQUOTAROOT \"INBOX\""
    );
    assert_eq!(
        command::get_quota_root("root \"quoted\"").unwrap(),
        "GETQUOTAROOT \"root \\\"quoted\\\"\""
    );

    let limits = vec![
        QuotaLimit::new(QuotaResourceName::Storage, 512).unwrap(),
        QuotaLimit::new(QuotaResourceName::Message, 1000).unwrap(),
        QuotaLimit::new(QuotaResourceName::parse("X-Vendor_Res").unwrap(), 7).unwrap(),
    ];
    assert_eq!(
        command::set_quota("#user/alice", &limits).unwrap(),
        "SETQUOTA \"#user/alice\" (STORAGE 512 MESSAGE 1000 X-Vendor_Res 7)"
    );
    assert_eq!(command::set_quota("", &[]).unwrap(), "SETQUOTA \"\" ()");
    assert_eq!(
        command::set_quota(
            "root",
            &[QuotaLimit::new(QuotaResourceName::Storage, MAX_QUOTA_VALUE).unwrap()],
        )
        .unwrap(),
        "SETQUOTA \"root\" (STORAGE 9223372036854775807)"
    );
}

#[test]
fn quota_resource_names_validate_atoms_and_preserve_extensions() {
    assert_eq!(
        QuotaResourceName::parse("storage").unwrap(),
        QuotaResourceName::Storage
    );
    assert_eq!(
        QuotaResourceName::parse("X-vendor-RES").unwrap(),
        QuotaResourceName::Extension("X-vendor-RES".to_owned())
    );

    for invalid in [
        "",
        "has space",
        "percent%resource",
        "star*resource",
        "bracket]resource",
        "brace{resource",
        "quote\"resource",
        "backslash\\resource",
        "control\0resource",
        "unicode-é",
    ] {
        assert_invalid_input(QuotaResourceName::parse(invalid));
        assert_invalid_input(command::set_quota(
            "root",
            &[QuotaLimit {
                name: QuotaResourceName::Extension(invalid.to_owned()),
                limit: 1,
            }],
        ));
    }
}

#[test]
fn quota_commands_reject_injection_out_of_range_limits_and_duplicates() {
    let valid = [QuotaLimit::new(QuotaResourceName::Storage, 1).unwrap()];
    for root in ["root\r\nNOOP", "root\nNOOP", "root\rNOOP", "root\0"] {
        assert_invalid_input(command::get_quota(root));
        assert_invalid_input(command::get_quota_root(root));
        assert_invalid_input(command::set_quota(root, &valid));
    }

    assert_invalid_input(QuotaLimit::new(
        QuotaResourceName::Storage,
        MAX_QUOTA_VALUE + 1,
    ));
    assert_invalid_input(command::set_quota(
        "root",
        &[QuotaLimit {
            name: QuotaResourceName::Storage,
            limit: MAX_QUOTA_VALUE + 1,
        }],
    ));

    let duplicates = [
        QuotaLimit::new(QuotaResourceName::parse("X-RES").unwrap(), 1).unwrap(),
        QuotaLimit::new(QuotaResourceName::parse("x-res").unwrap(), 2).unwrap(),
    ];
    assert_invalid_input(command::set_quota("root", &duplicates));
}

#[test]
fn append_prefix_builds_literal_markers_without_message_bytes_or_line_endings() {
    assert_eq!(
        command::append_prefix("INBOX", &[], None, 123, false).unwrap(),
        "APPEND \"INBOX\" {123}"
    );
    assert_eq!(
        command::append_prefix("INBOX", &[], None, 0, true).unwrap(),
        "APPEND \"INBOX\" {0+}"
    );
    assert_eq!(
        command::append_prefix(
            "Archive 2026",
            &["\\Seen", "$Important"],
            Some("17-Jul-1996 02:44:25 +0700"),
            12345,
            true,
        )
        .unwrap(),
        "APPEND \"Archive 2026\" (\\Seen $Important) \"17-Jul-1996 02:44:25 +0700\" {12345+}"
    );
    assert_eq!(
        command::append_prefix("INBOX", &[], Some(" 1-Feb-1994 13:14:15 +0000"), 1, false).unwrap(),
        "APPEND \"INBOX\" \" 1-Feb-1994 13:14:15 +0000\" {1}"
    );
    assert_eq!(
        command::append_prefix("INBOX", &[], Some("29-Feb-2024 23:59:59 -1230"), 1, false).unwrap(),
        "APPEND \"INBOX\" \"29-Feb-2024 23:59:59 -1230\" {1}"
    );

    let prefix = command::append_prefix("INBOX", &[], None, 123, false).unwrap();
    assert!(prefix.ends_with("{123}"));
    assert!(!prefix.contains('\r'));
    assert!(!prefix.contains('\n'));

    assert_eq!(
        command::append_prefix("Boîte", &[], None, 1, false).unwrap(),
        "APPEND \"Boîte\" {1}"
    );
}

#[test]
fn append_prefix_rejects_injection_invalid_flags_lengths_and_dates() {
    assert_invalid_input(command::append_prefix("INBOX\r\nNOOP", &[], None, 1, false));
    assert_invalid_input(command::append_prefix(
        "INBOX",
        &["bad flag"],
        None,
        1,
        false,
    ));
    assert_invalid_input(command::append_prefix("INBOX", &["\\"], None, 1, false));

    if let Ok(oversized) = usize::try_from(i64::MAX).map(|length| length + 1) {
        assert_invalid_input(command::append_prefix("INBOX", &[], None, oversized, false));
    }

    for date in [
        "",
        "1-Feb-1994 13:14:15 +0000",
        "01-Feb-94 13:14:15 +0000",
        "01-Feb-1994 13:14:15 +0000 ",
        " 1-feb-1994 13:14:15 +0000",
        " 1-Foo-1994 13:14:15 +0000",
        "00-Feb-1994 13:14:15 +0000",
        "32-Feb-1994 13:14:15 +0000",
        "31-Apr-1994 13:14:15 +0000",
        "29-Feb-2023 13:14:15 +0000",
        "30-Feb-2024 13:14:15 +0000",
        " 1-Feb-0000 13:14:15 +0000",
        " 1-Feb-1994 24:14:15 +0000",
        " 1-Feb-1994 13:60:15 +0000",
        " 1-Feb-1994 13:14:60 +0000",
        " 1-Feb-1994 13:14:15 +2400",
        " 1-Feb-1994 13:14:15 +0060",
        " 1-Feb-1994T13:14:15 +0000",
        " 1-Feb-1994 13:14:15Z+0000",
        " 1-Feb-1994 13:14:15 +0000\"\r\nNOOP",
        " 1-Feb-1994 13:14:15 +000é",
    ] {
        assert_invalid_input(command::append_prefix("INBOX", &[], Some(date), 1, false));
    }
}

#[test]
fn search_commands_preserve_valid_criteria() {
    assert_eq!(
        command::search("UNSEEN SINCE 1-Feb-1994").unwrap(),
        "SEARCH UNSEEN SINCE 1-Feb-1994"
    );
    assert_eq!(
        command::uid_search("OR FROM \"alice@example.com\" SUBJECT \"release\"").unwrap(),
        "UID SEARCH OR FROM \"alice@example.com\" SUBJECT \"release\""
    );
    assert_eq!(
        command::search("(OR SEEN UNSEEN) TEXT \"a \\\"quoted\\\" value\"").unwrap(),
        "SEARCH (OR SEEN UNSEEN) TEXT \"a \\\"quoted\\\" value\""
    );
}

#[test]
fn search_and_fetch_fragments_reject_injection_controls_literals_and_imbalance() {
    let sequence = SequenceSet::parse("1").unwrap();
    for bad in [
        "",
        "   ",
        " SEEN",
        "SEEN ",
        "SEEN\r\nNOOP",
        "SEEN\nNOOP",
        "SEEN\0",
        "SEENé",
        "(OR SEEN UNSEEN",
        "OR SEEN UNSEEN)",
        "SUBJECT \"unterminated",
        "SUBJECT \"bad\\qescape\"",
        "SUBJECT {3}",
        "BODY[HEADER",
    ] {
        assert_invalid_input(command::search(bad));
        assert_invalid_input(command::uid_search(bad));
        assert_invalid_input(command::fetch(&sequence, bad));
        assert_invalid_input(command::uid_fetch(&sequence, bad));
    }
}

#[test]
fn sort_and_thread_commands_use_exact_rfc5256_wire_order() {
    let utf8 = Charset::new("UTF-8").unwrap();
    let ascii = Charset::new("US-ASCII").unwrap();
    let sort_keys = [
        SortCriterion::ascending(SortKey::Subject),
        SortCriterion::descending(SortKey::Date),
    ];

    assert_eq!(
        command::sort(&sort_keys, &utf8, "UNSEEN SINCE 1-Feb-1994").unwrap(),
        "SORT (SUBJECT REVERSE DATE) UTF-8 UNSEEN SINCE 1-Feb-1994"
    );
    assert_eq!(
        command::uid_sort(&sort_keys, &utf8, "UID 1:* OR SEEN UNSEEN").unwrap(),
        "UID SORT (SUBJECT REVERSE DATE) UTF-8 UID 1:* OR SEEN UNSEEN"
    );
    assert_eq!(
        command::thread(&ThreadAlgorithm::OrderedSubject, &ascii, "TEXT \"gewp\"").unwrap(),
        "THREAD ORDEREDSUBJECT US-ASCII TEXT \"gewp\""
    );
    assert_eq!(
        command::uid_thread(&ThreadAlgorithm::References, &utf8, "SINCE 5-Mar-2000").unwrap(),
        "UID THREAD REFERENCES UTF-8 SINCE 5-Mar-2000"
    );
}

#[test]
fn sort_and_thread_preserve_case_and_extension_atoms() {
    let charset = Charset::new("utf-8").unwrap();
    let algorithm = ThreadAlgorithm::extension("X-EXPERIMENTAL").unwrap();
    assert_eq!(
        command::thread(&algorithm, &charset, "ALL").unwrap(),
        "THREAD X-EXPERIMENTAL utf-8 ALL"
    );

    let sort_keys = [
        SortCriterion::ascending(SortKey::Arrival),
        SortCriterion::ascending(SortKey::Cc),
        SortCriterion::ascending(SortKey::From),
        SortCriterion::ascending(SortKey::Size),
        SortCriterion::ascending(SortKey::To),
    ];
    assert_eq!(
        command::sort(&sort_keys, &charset, "ALL").unwrap(),
        "SORT (ARRIVAL CC FROM SIZE TO) utf-8 ALL"
    );
}

#[test]
fn charset_names_validate_mime_alphabet_and_quote_imap_atom_specials() {
    for valid in [
        "UTF-8",
        "US-ASCII",
        "ISO-8859-1",
        "utf-8",
        "x-user-defined",
        "X%{charset}~",
    ] {
        Charset::new(valid).unwrap();
    }

    let quoted = Charset::new("X%{charset}~").unwrap();
    assert_eq!(
        command::sort(&[SortCriterion::ascending(SortKey::Date)], &quoted, "ALL").unwrap(),
        "SORT (DATE) \"X%{charset}~\" ALL"
    );

    for invalid in [
        "",
        "has space",
        "quote\"charset",
        "backslash\\charset",
        "unicode-é",
        "control\x7f",
        "line\r\nNOOP",
        "wild*card",
        "bracket[charset",
    ] {
        assert_invalid_input(Charset::new(invalid));
    }
}

#[test]
fn thread_algorithm_extensions_validate_imap_atoms() {
    for valid in ["X-THREAD", "vendor.algorithm", "A1"] {
        assert_eq!(ThreadAlgorithm::extension(valid).unwrap().as_str(), valid);
    }
    for invalid in [
        "",
        "has space",
        "wild*card",
        "list%wildcard",
        "quote\"atom",
        "brace{atom",
        "bracket]atom",
        "backslash\\atom",
        "unicode-é",
    ] {
        assert_invalid_input(ThreadAlgorithm::extension(invalid));
    }

    let charset = Charset::new("UTF-8").unwrap();
    let invalid = ThreadAlgorithm::Extension("not valid".to_owned());
    assert_invalid_input(command::thread(&invalid, &charset, "ALL"));
    assert_invalid_input(command::uid_thread(&invalid, &charset, "ALL"));
}

#[test]
fn sort_and_thread_reject_empty_programs_and_malformed_criteria() {
    let charset = Charset::new("UTF-8").unwrap();
    let sort_keys = [SortCriterion::ascending(SortKey::Date)];

    assert_invalid_input(command::sort(&[], &charset, "ALL"));
    assert_invalid_input(command::uid_sort(&[], &charset, "ALL"));

    for bad in [
        "",
        "   ",
        " ALL",
        "ALL ",
        "ALL\r\nNOOP",
        "ALL\nNOOP",
        "ALL\0",
        "SUBJECT é",
        "(OR SEEN UNSEEN",
        "OR SEEN UNSEEN)",
        "SUBJECT \"unterminated",
        "SUBJECT \"bad\\qescape\"",
        "SUBJECT {3}",
    ] {
        assert_invalid_input(command::sort(&sort_keys, &charset, bad));
        assert_invalid_input(command::uid_sort(&sort_keys, &charset, bad));
        assert_invalid_input(command::thread(&ThreadAlgorithm::References, &charset, bad));
        assert_invalid_input(command::uid_thread(
            &ThreadAlgorithm::References,
            &charset,
            bad,
        ));
    }
}

#[test]
fn fetch_commands_build_sequence_and_item_expressions() {
    let sequence = SequenceSet::parse("1:4").unwrap();
    assert_eq!(
        command::fetch(&sequence, "(UID FLAGS BODY.PEEK[])").unwrap(),
        "FETCH 1:4 (UID FLAGS BODY.PEEK[])"
    );
    assert_eq!(
        command::uid_fetch(&sequence, "BODY[HEADER.FIELDS (FROM TO)]").unwrap(),
        "UID FETCH 1:4 BODY[HEADER.FIELDS (FROM TO)]"
    );
    assert_eq!(command::fetch(&sequence, "FULL").unwrap(), "FETCH 1:4 FULL");
}

#[test]
fn store_validates_operations_and_flags() {
    let sequence = SequenceSet::parse("2:*").unwrap();
    assert_eq!(
        command::store(&sequence, "+FLAGS.SILENT", &["\\Seen", "$Important"]).unwrap(),
        "STORE 2:* +FLAGS.SILENT (\\Seen $Important)"
    );
    assert_eq!(
        command::store(&sequence, "-flags", &["\\Deleted"]).unwrap(),
        "STORE 2:* -FLAGS (\\Deleted)"
    );
    assert_eq!(
        command::uid_store(&sequence, "+FLAGS.SILENT", &["\\Seen", "$Important"]).unwrap(),
        "UID STORE 2:* +FLAGS.SILENT (\\Seen $Important)"
    );
    assert_eq!(
        command::uid_store(&sequence, "-flags", &["\\Deleted"]).unwrap(),
        "UID STORE 2:* -FLAGS (\\Deleted)"
    );

    for operation in ["", "FLAGS.SILENTX", "++FLAGS", "+FLAGS ", "+FLAGS\n"] {
        assert_invalid_input(command::store(&sequence, operation, &["\\Seen"]));
        assert_invalid_input(command::uid_store(&sequence, operation, &["\\Seen"]));
    }
    assert_invalid_input(command::store(&sequence, "+FLAGS", &[]));
    assert_invalid_input(command::uid_store(&sequence, "+FLAGS", &[]));
    for flag in ["", "\\", "bad flag", "bad\0flag", "bad]flag", "bad\\flag"] {
        assert_invalid_input(command::store(&sequence, "+FLAGS", &[flag]));
        assert_invalid_input(command::uid_store(&sequence, "+FLAGS", &[flag]));
    }
}

#[test]
fn uid_expunge_builds_uid_sequence_commands() {
    let sequence = SequenceSet::parse("3,5:7").unwrap();
    assert_eq!(
        command::uid_expunge(&sequence).unwrap(),
        "UID EXPUNGE 3,5:7"
    );

    let star = SequenceSet::parse("1:*").unwrap();
    assert_eq!(command::uid_expunge(&star).unwrap(), "UID EXPUNGE 1:*");
}

#[test]
fn condstore_and_qresync_select_commands_are_serialized() {
    assert_eq!(
        command::select_condstore("INBOX").unwrap(),
        "SELECT \"INBOX\" (CONDSTORE)"
    );
    assert_eq!(
        command::examine_condstore("Archive").unwrap(),
        "EXAMINE \"Archive\" (CONDSTORE)"
    );

    let selection = QResyncSelection {
        uid_validity: 67890007,
        highest_modseq: 90060115194045000,
        known_uids: Some(SequenceSet::parse("41:211,214:541").unwrap()),
        sequence_match_data: Some((
            SequenceSet::parse("5000,7500").unwrap(),
            SequenceSet::parse("15000,22500").unwrap(),
        )),
    };
    assert_eq!(
        command::select_qresync("INBOX", &selection).unwrap(),
        "SELECT \"INBOX\" (QRESYNC (67890007 90060115194045000 41:211,214:541 (5000,7500 15000,22500)))"
    );
    assert_eq!(
        command::examine_qresync("INBOX", &selection).unwrap(),
        "EXAMINE \"INBOX\" (QRESYNC (67890007 90060115194045000 41:211,214:541 (5000,7500 15000,22500)))"
    );

    for invalid in [
        QResyncSelection {
            uid_validity: 0,
            ..selection.clone()
        },
        QResyncSelection {
            highest_modseq: 0,
            ..selection.clone()
        },
        QResyncSelection {
            known_uids: Some(SequenceSet::parse("1:*").unwrap()),
            ..selection.clone()
        },
    ] {
        assert_invalid_input(command::select_qresync("INBOX", &invalid));
        assert_invalid_input(command::examine_qresync("INBOX", &invalid));
    }
}

#[test]
fn condstore_fetch_and_store_modifiers_are_serialized() {
    let sequence = SequenceSet::parse("1:4").unwrap();
    assert_eq!(
        command::fetch_changedsince(&sequence, "(FLAGS)", 12345).unwrap(),
        "FETCH 1:4 (FLAGS) (CHANGEDSINCE 12345)"
    );
    assert_eq!(
        command::uid_fetch_changedsince(&sequence, "(FLAGS)", 12345, false).unwrap(),
        "UID FETCH 1:4 (FLAGS) (CHANGEDSINCE 12345)"
    );
    assert_eq!(
        command::uid_fetch_changedsince(&sequence, "(FLAGS)", 12345, true).unwrap(),
        "UID FETCH 1:4 (FLAGS) (CHANGEDSINCE 12345 VANISHED)"
    );
    assert_eq!(
        command::store_unchangedsince(&sequence, 96, "+FLAGS.SILENT", &["\\Seen"]).unwrap(),
        "STORE 1:4 (UNCHANGEDSINCE 96) +FLAGS.SILENT (\\Seen)"
    );
    assert_eq!(
        command::uid_store_unchangedsince(&sequence, 96, "-FLAGS", &["\\Deleted"]).unwrap(),
        "UID STORE 1:4 (UNCHANGEDSINCE 96) -FLAGS (\\Deleted)"
    );

    assert_invalid_input(command::fetch_changedsince(&sequence, "(FLAGS)", 0));
    assert_invalid_input(command::uid_fetch_changedsince(
        &sequence, "(FLAGS)", 0, false,
    ));
    assert_eq!(
        command::store_unchangedsince(&sequence, 0, "+FLAGS", &["\\Seen"]).unwrap(),
        "STORE 1:4 (UNCHANGEDSINCE 0) +FLAGS (\\Seen)"
    );
    assert_eq!(
        command::uid_store_unchangedsince(&sequence, 0, "+FLAGS", &["\\Seen"]).unwrap(),
        "UID STORE 1:4 (UNCHANGEDSINCE 0) +FLAGS (\\Seen)"
    );
}

#[test]
fn copy_and_move_commands_include_uid_variants() {
    let sequence = SequenceSet::parse("3,5:7").unwrap();
    assert_eq!(
        command::copy(&sequence, "Archive").unwrap(),
        "COPY 3,5:7 \"Archive\""
    );
    assert_eq!(
        command::uid_copy(&sequence, "Archive").unwrap(),
        "UID COPY 3,5:7 \"Archive\""
    );
    assert_eq!(
        command::move_messages(&sequence, "Archive").unwrap(),
        "MOVE 3,5:7 \"Archive\""
    );
    assert_eq!(
        command::uid_move(&sequence, "Archive").unwrap(),
        "UID MOVE 3,5:7 \"Archive\""
    );

    assert_invalid_input(command::copy(&sequence, "Archive\r\nNOOP"));
    assert_invalid_input(command::uid_copy(&sequence, "Archive\r\nNOOP"));
    assert_invalid_input(command::move_messages(&sequence, "Archive\r\nNOOP"));
    assert_invalid_input(command::uid_move(&sequence, "Archive\r\nNOOP"));
}

#[test]
fn generated_commands_do_not_include_tags_or_line_endings() {
    let sequence = SequenceSet::parse("1").unwrap();
    let commands = [
        command::login("alice", "secret").unwrap(),
        command::authenticate("PLAIN", Some("AAAA")).unwrap(),
        command::enable(&["IMAP4rev2"]).unwrap(),
        command::select("INBOX").unwrap(),
        command::examine("INBOX").unwrap(),
        command::create("Archive").unwrap(),
        command::delete("Archive").unwrap(),
        command::rename("Archive", "Archive 2026").unwrap(),
        command::subscribe("Archive").unwrap(),
        command::unsubscribe("Archive").unwrap(),
        command::list("", "*").unwrap(),
        command::list_extended(
            &[ListSelectOption::Subscribed],
            "",
            &["*"],
            &[ListReturnOption::Children],
        )
        .unwrap(),
        command::namespace(),
        command::id(&IdParameters::Nil).unwrap(),
        command::status("INBOX", &[StatusItem::Messages]).unwrap(),
        command::get_quota("").unwrap(),
        command::get_quota_root("INBOX").unwrap(),
        command::set_quota(
            "",
            &[QuotaLimit::new(QuotaResourceName::Storage, 1).unwrap()],
        )
        .unwrap(),
        command::append_prefix("INBOX", &["\\Seen"], None, 123, false).unwrap(),
        command::close(),
        command::unselect(),
        command::expunge(),
        command::search("ALL").unwrap(),
        command::uid_search("ALL").unwrap(),
        command::fetch(&sequence, "FLAGS").unwrap(),
        command::uid_fetch(&sequence, "FLAGS").unwrap(),
        command::store(&sequence, "+FLAGS", &["\\Seen"]).unwrap(),
        command::uid_store(&sequence, "+FLAGS", &["\\Seen"]).unwrap(),
        command::uid_expunge(&sequence).unwrap(),
        command::copy(&sequence, "Archive").unwrap(),
        command::uid_copy(&sequence, "Archive").unwrap(),
        command::move_messages(&sequence, "Archive").unwrap(),
        command::uid_move(&sequence, "Archive").unwrap(),
    ];

    for generated in commands {
        assert!(!generated.contains('\r'), "{generated:?}");
        assert!(!generated.contains('\n'), "{generated:?}");
        assert!(!generated.starts_with(char::is_numeric), "{generated:?}");
    }
}
