use imap_rs::error::Error;
use imap_rs::mutf7::{decode, encode};
use pretty_assertions::assert_eq;

fn invalid_input_message(input: &str) -> String {
    match decode(input) {
        Err(Error::InvalidInput(message)) => message,
        Err(error) => panic!("expected InvalidInput for {input:?}, got {error:?}"),
        Ok(value) => panic!("expected {input:?} to be rejected, decoded to {value:?}"),
    }
}

fn assert_invalid_input(input: &str, expected: &str) {
    let message = invalid_input_message(input);
    assert!(
        message.contains(expected),
        "expected error for {input:?} to contain {expected:?}, got {message:?}"
    );
}

#[test]
fn printable_ascii_is_left_untouched() {
    let printable: String = (0x20u8..=0x7e)
        .map(char::from)
        .filter(|ch| *ch != '&')
        .collect();

    assert_eq!(encode(&printable), printable);
    assert_eq!(decode(&printable).unwrap(), printable);
}

#[test]
fn ampersands_use_shift_escape() {
    assert_eq!(encode("&"), "&-");
    assert_eq!(decode("&-").unwrap(), "&");

    assert_eq!(encode("R&D &&"), "R&-D &-&-");
    assert_eq!(decode("R&-D &-&-").unwrap(), "R&D &&");

    assert_eq!(encode("&-"), "&--");
    assert_eq!(decode("&--").unwrap(), "&-");
}

#[test]
fn rfc3501_mailbox_name_example_round_trips() {
    let unicode = "~peter/mail/日本語/台北";
    let wire = "~peter/mail/&ZeVnLIqe-/&U,BTFw-";

    assert_eq!(encode(unicode), wire);
    assert_eq!(decode(wire).unwrap(), unicode);
    assert!(wire.contains("&U,BTFw-"));
    assert!(!wire.contains('='));
}

#[test]
fn common_non_ascii_mailbox_names_use_utf16be_modified_base64() {
    let cases = [
        ("Boîte aux lettres", "Bo&AO4-te aux lettres"),
        ("Müller", "M&APw-ller"),
        ("Café", "Caf&AOk-"),
        ("€ finance", "&IKw- finance"),
        ("é日本", "&AOll5Wcs-"),
    ];

    for (unicode, wire) in cases {
        assert_eq!(encode(unicode), wire);
        assert_eq!(decode(wire).unwrap(), unicode);
    }
}

#[test]
fn surrogate_pairs_are_encoded_as_utf16be() {
    assert_eq!(encode("😀"), "&2D3eAA-");
    assert_eq!(decode("&2D3eAA-").unwrap(), "😀");

    assert_eq!(encode("x😀y"), "x&2D3eAA-y");
    assert_eq!(decode("x&2D3eAA-y").unwrap(), "x😀y");
}

#[test]
fn control_characters_are_allowed_only_inside_shift_sequences() {
    let unicode = "a\u{1}\u{7f}b";

    assert_eq!(encode(unicode), "a&AAEAfw-b");
    assert_eq!(decode("a&AAEAfw-b").unwrap(), unicode);

    for input in ["\u{0}", "\t", "\n", "\r", "\u{1f}", "\u{7f}"] {
        assert_invalid_input(input, "must be encoded in a shift sequence");
    }
}

#[test]
fn direct_non_ascii_input_is_rejected() {
    assert_invalid_input("é", "must be encoded in a shift sequence");
    assert_invalid_input("日本語", "must be encoded in a shift sequence");
}

#[test]
fn rejects_unterminated_and_trailing_shift_data() {
    for input in ["&", "&A", "abc&2D3eAA", "&ZeVnLIqe"] {
        assert_invalid_input(input, "unterminated");
    }
}

#[test]
fn rejects_malformed_shift_sequence_characters() {
    for input in ["&&-", "&AA/-", "&AA=-", "&A A-", "&A\u{7f}-"] {
        assert_invalid_input(input, "invalid modified base64");
    }
}

#[test]
fn rejects_bad_modified_base64_lengths_and_trailing_bits() {
    assert_invalid_input("&A-", "invalid length");
    assert_invalid_input("&AAAAA-", "invalid length");
    assert_invalid_input("&AB-", "non-zero trailing bits");
    assert_invalid_input("&AOl-", "non-zero trailing bits");
}

#[test]
fn rejects_incomplete_utf16_code_units() {
    assert_invalid_input("&AA-", "incomplete UTF-16");
    assert_invalid_input("&AAAA-", "incomplete UTF-16");
}

#[test]
fn rejects_isolated_and_misordered_surrogates() {
    for input in ["&2AA-", "&3AA-", "&2AAA6Q-", "&AOncAA-"] {
        assert_invalid_input(input, "isolated UTF-16 surrogate");
    }
}

#[test]
fn rejects_printable_ascii_encoded_in_shift_sequences() {
    for input in ["&AEE-", "&ACY-", "&ACA-"] {
        assert_invalid_input(input, "printable ASCII");
    }
}

#[test]
fn round_trips_mixed_boundary_cases() {
    let names = [
        "",
        "INBOX",
        "R&D",
        "archive/2026-11",
        "ends with hyphen-",
        "é-",
        "&-",
        "日本語",
        "mixed ASCII & 日本語 😀",
        "😀😀",
        "\u{10000}\u{10ffff}",
        "control\u{0}\u{1f}\u{7f}shifted",
    ];

    for name in names {
        let encoded = encode(name);
        assert!(encoded.is_ascii(), "encoded form is not ASCII: {encoded:?}");
        assert!(
            !encoded.contains('='),
            "encoded form has padding: {encoded:?}"
        );
        assert_eq!(decode(&encoded).unwrap(), name);
    }
}
