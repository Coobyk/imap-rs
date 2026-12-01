use imap_rs::parser::parse_response;
use std::panic::{AssertUnwindSafe, catch_unwind};

const VALID_FIXTURES: &[(&str, &[u8])] = &[
    (
        "valid_tagged_ok",
        include_bytes!("fixtures/parse_response/valid_tagged_ok"),
    ),
    (
        "valid_tagged_no_response_code",
        include_bytes!("fixtures/parse_response/valid_tagged_no_response_code"),
    ),
    (
        "valid_tagged_bad",
        include_bytes!("fixtures/parse_response/valid_tagged_bad"),
    ),
    (
        "valid_continuation",
        include_bytes!("fixtures/parse_response/valid_continuation"),
    ),
    (
        "valid_capability",
        include_bytes!("fixtures/parse_response/valid_capability"),
    ),
    (
        "valid_list",
        include_bytes!("fixtures/parse_response/valid_list"),
    ),
    (
        "valid_list_extended",
        include_bytes!("fixtures/parse_response/valid_list_extended"),
    ),
    (
        "valid_flags",
        include_bytes!("fixtures/parse_response/valid_flags"),
    ),
    (
        "valid_exists",
        include_bytes!("fixtures/parse_response/valid_exists"),
    ),
    (
        "valid_search",
        include_bytes!("fixtures/parse_response/valid_search"),
    ),
    (
        "valid_esearch_compact",
        include_bytes!("fixtures/parse_response/valid_esearch_compact"),
    ),
    (
        "valid_esearch_wildcard",
        include_bytes!("fixtures/parse_response/valid_esearch_wildcard"),
    ),
    (
        "valid_esearch_huge_range",
        include_bytes!("fixtures/parse_response/valid_esearch_huge_range"),
    ),
    (
        "valid_esearch_empty",
        include_bytes!("fixtures/parse_response/valid_esearch_empty"),
    ),
    (
        "valid_namespace",
        include_bytes!("fixtures/parse_response/valid_namespace"),
    ),
    (
        "valid_status",
        include_bytes!("fixtures/parse_response/valid_status"),
    ),
    (
        "valid_fetch_nested_list",
        include_bytes!("fixtures/parse_response/valid_fetch_nested_list"),
    ),
    (
        "valid_fetch_literal",
        include_bytes!("fixtures/parse_response/valid_fetch_literal"),
    ),
    (
        "valid_fetch_short_literal",
        include_bytes!("fixtures/parse_response/valid_fetch_short_literal"),
    ),
];

const MALFORMED_FIXTURES: &[(&str, &[u8])] = &[
    (
        "malformed_empty",
        include_bytes!("fixtures/parse_response/malformed_empty"),
    ),
    (
        "malformed_missing_crlf",
        include_bytes!("fixtures/parse_response/malformed_missing_crlf"),
    ),
    (
        "truncated_tagged_status",
        include_bytes!("fixtures/parse_response/truncated_tagged_status"),
    ),
    (
        "truncated_literal_header",
        include_bytes!("fixtures/parse_response/truncated_literal_header"),
    ),
    (
        "truncated_list",
        include_bytes!("fixtures/parse_response/truncated_list"),
    ),
    (
        "malformed_unterminated_quote",
        include_bytes!("fixtures/parse_response/malformed_unterminated_quote"),
    ),
    (
        "malformed_mismatched_parens",
        include_bytes!("fixtures/parse_response/malformed_mismatched_parens"),
    ),
    (
        "malformed_non_utf8",
        include_bytes!("fixtures/parse_response/malformed_non_utf8"),
    ),
    (
        "malformed_null_bytes",
        include_bytes!("fixtures/parse_response/malformed_null_bytes"),
    ),
    (
        "malformed_lf_only",
        include_bytes!("fixtures/parse_response/malformed_lf_only"),
    ),
    (
        "malformed_atom_noise",
        include_bytes!("fixtures/parse_response/malformed_atom_noise"),
    ),
];

fn assert_returns_instead_of_panicking(context: &str, input: &[u8]) {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let _ = parse_response(input);
    }));

    assert!(
        outcome.is_ok(),
        "parse_response panicked for {context}; input bytes: {input:?}"
    );
}

#[test]
fn rfc_style_valid_fixtures_return() {
    for (name, input) in VALID_FIXTURES {
        assert_returns_instead_of_panicking(name, input);
    }
}

#[test]
fn malformed_and_truncated_fixtures_return() {
    for (name, input) in MALFORMED_FIXTURES {
        assert_returns_instead_of_panicking(name, input);
    }
}

#[test]
fn small_inline_valid_responses_return() {
    let inputs: &[&[u8]] = &[
        b"* OK IMAP4rev2 server ready\r\n",
        b"* PREAUTH logged in\r\n",
        b"* BYE server shutting down\r\n",
        b"+ idling\r\n",
        b"A001 OK NOOP completed\r\n",
        b"* ENABLED CONDSTORE QRESYNC\r\n",
        b"* 7 RECENT\r\n",
        b"* 3 EXPUNGE\r\n",
        b"* ESEARCH (TAG \"A282\") UID MIN 2 MAX 9 ALL 2,4,9 COUNT 3\r\n",
    ];

    for (index, input) in inputs.iter().enumerate() {
        assert_returns_instead_of_panicking(&format!("inline valid response {index}"), input);
    }
}

#[test]
fn single_bytes_and_control_bytes_return() {
    for byte in 0..=u8::MAX {
        assert_returns_instead_of_panicking(&format!("single byte {byte:#04x}"), &[byte]);
    }

    let all_bytes: Vec<u8> = (0..=u8::MAX).collect();
    assert_returns_instead_of_panicking("all byte values", &all_bytes);
}

#[test]
fn every_truncation_of_literal_response_returns() {
    let input = include_bytes!("fixtures/parse_response/valid_fetch_literal");

    for end in 0..input.len() {
        assert_returns_instead_of_panicking(
            &format!("valid_fetch_literal prefix of length {end}"),
            &input[..end],
        );
    }
}

#[test]
fn literal_length_edge_cases_return() {
    let inputs: &[&[u8]] = &[
        b"* 1 FETCH (BODY[] {0}\r\n)\r\n",
        b"* 1 FETCH (BODY[] {18446744073709551615}\r\n)\r\n",
        b"* 1 FETCH (BODY[] {18446744073709551616}\r\n)\r\n",
        b"* 1 FETCH (BODY[] {0000000000000000000000001}\r\nx)\r\n",
        b"* 1 FETCH (BODY[] {-1}\r\n)\r\n",
        b"* 1 FETCH (BODY[] {1+}\r\nx)\r\n",
    ];

    for (index, input) in inputs.iter().enumerate() {
        assert_returns_instead_of_panicking(&format!("literal edge case {index}"), input);
    }
}

#[test]
fn nested_delimiter_edge_cases_return() {
    for depth in [1_usize, 2, 8, 32, 64, 128] {
        let mut input = Vec::with_capacity(depth * 2 + 8);
        input.extend_from_slice(b"* X ");
        input.extend(std::iter::repeat_n(b'(', depth));
        input.extend(std::iter::repeat_n(b')', depth));
        input.extend_from_slice(b"\r\n");
        assert_returns_instead_of_panicking(&format!("balanced nesting depth {depth}"), &input);

        let mut unbalanced = input.clone();
        unbalanced.insert(5, b'(');
        assert_returns_instead_of_panicking(
            &format!("unbalanced nesting depth {depth}"),
            &unbalanced,
        );
    }
}

#[test]
fn deterministic_binary_inputs_return() {
    let mut state = 0x1f2e_3d4c_u32;

    for len in [0_usize, 1, 2, 3, 4, 8, 16, 32, 64] {
        for case_index in 0..24 {
            let mut input = Vec::with_capacity(len);
            for _ in 0..len {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                input.push((state & 0xff) as u8);
            }

            assert_returns_instead_of_panicking(
                &format!("deterministic binary input len={len} case={case_index}"),
                &input,
            );
        }
    }
}
