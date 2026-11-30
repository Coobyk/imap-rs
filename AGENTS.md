# Project Agent Notes

## Verification

Run these before considering implementation work complete:

- `cargo fmt --all -- --check`
- `cargo clippy --all-targets -- -D warnings`
- `cargo test --all-targets`
- `cargo check --manifest-path fuzz/Cargo.toml`

## Conventions

- Rust edition 2024, MIT license.
- Tokio-first async client implementation.
- Keep dependencies minimal; do not add existing IMAP protocol/client crates.
- Implement IMAP parsing, serialization, authentication encoding, and protocol state handling in this repository.
- Preserve both IMAP4rev1 interoperability and modern RFC 9051/IMAP4rev2 behavior.
- Plaintext connections are for local tests only; TLS certificate validation must remain strict by default.
