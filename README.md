<img src="assets/icon.svg" width="64" height="64" alt="">

# imap-rs

A dependency-conscious asynchronous IMAP client implemented in Rust from scratch.

The crate implements the IMAP wire protocol itself rather than wrapping an
existing IMAP protocol crate. It supports IMAP4rev1 interoperability and modern
IMAP4rev2 (RFC 9051) behavior, including explicit revision negotiation.

## Features

- Tokio-first asynchronous client API
- Strict TLS validation with implicit TLS and STARTTLS upgrade
- STARTTLS capability validation and post-upgrade capability refresh
- LOGIN, SASL PLAIN, OAUTHBEARER, and XOAUTH2 authentication
- SASL initial responses when permitted by IMAP4rev2 or `SASL-IR`
- Core mailbox operations, UID operations, MOVE, streaming APPEND, and IDLE
- Detailed operation metadata for unsolicited responses, `APPENDUID`, and
  `COPYUID`
- Hand-written binary-safe protocol parser and command serializer
- Configurable logical-response and ESEARCH expansion limits
- Modified UTF-7 mailbox-name codec for IMAP4rev1 interoperability
- Minimal runtime/TLS dependencies and no existing IMAP implementation crates
- Rigorous local parser, command, transport, fuzz-regression, and client
  state-machine tests

## Example

```rust,no_run
use imap_rs::{Client, ImapRevision, SequenceSet};

#[tokio::main]
async fn main() -> imap_rs::Result<()> {
    let mut client = Client::connect_tls("imap.example.com", 993).await?;
    client.login("alice@example.com", "secret").await?;

    // Servers advertising both revisions use rev1 semantics until rev2 is
    // enabled explicitly. ENABLE must be issued after authentication and
    // before selecting a mailbox.
    client.capability().await?;
    if client.supports_capability("IMAP4rev2") && client.imap_revision() != ImapRevision::Rev2 {
        client.enable_imap4rev2().await?;
    }

    let mailbox = client.select("INBOX").await?;
    println!("INBOX has {:?} messages", mailbox.messages);

    let first = SequenceSet::parse("1")?;
    let messages = client.fetch(&first, "(UID FLAGS BODY.PEEK[])").await?;
    println!("fetched {} message response(s)", messages.len());

    client.logout().await?;
    Ok(())
}
```

For a plaintext local test server, use `Client::connect_plaintext`. For port
143 with upgrade, use `Client::connect_starttls`.

## Operation metadata and unsolicited events

High-level convenience methods return only their primary values. Every method
also has a `_detailed` variant that returns `OperationResult<T>` with complete
command metadata. Use these variants when synchronization correctness matters:

```rust,no_run
# async fn example(client: &mut imap_rs::Client) -> imap_rs::Result<()> {
use imap_rs::SequenceSet;

let uids = SequenceSet::parse("10:12")?;
let operation = client.uid_move_detailed(&uids, "Archive").await?;

if let Some(copy_uid) = operation.metadata.copy_uid() {
    println!("copied UIDs {} to {}", copy_uid.source_uids, copy_uid.destination_uids);
}

// EXPUNGE responses always contain message sequence numbers, never UIDs,
// even for UID MOVE or UID EXPUNGE.
for sequence_number in operation.metadata.expunge_sequence_numbers() {
    println!("sequence number {sequence_number} was expunged");
}

for event in operation.metadata.events() {
    println!("unsolicited or auxiliary response: {event:?}");
}
# Ok(())
# }
```

Events observed internally around IDLE startup/shutdown are kept separate and
can be retrieved with `take_pending_events()` rather than being attributed to
an unrelated later command.

This client is serialized and does not use a background reader. Therefore,
server data sent while no command or IDLE operation is being read cannot be
observed until a later read. Within one command, solicited and unsolicited
`FETCH` responses cannot always be classified perfectly.

## Mailbox names

IMAP4rev2 uses UTF-8 mailbox names, so Unicode names can be passed directly to
mailbox APIs when speaking rev2. For IMAP4rev1 interoperability, encode them
with `imap_rs::mutf7::encode` first and decode returned names with
`imap_rs::mutf7::decode`.

## Protocol-safety behavior

- Capabilities observed before STARTTLS are discarded and re-read after the
  TLS upgrade.
- `STARTTLS` is not attempted unless the server advertises it, and STARTTLS is
  rejected for already-authenticated `PREAUTH` connections.
- Authentication uses inline SASL initial responses only when IMAP4rev2 or
  `SASL-IR` permits them; otherwise the client waits for a continuation.
- Unexpected authentication challenges are cancelled on the wire when possible.
- Fatal `BYE`, mismatched tags, malformed responses, and unrecoverable
  continuation desynchronization poison the connection so later commands fail
  locally instead of being interpreted in the wrong protocol context.
- Transport assembly is literal-aware and bounds expanded logical responses.

## Current limitations

The implementation is suitable for early use and further protocol development,
but the API should still be treated as unstable. In particular:

- Commands are serialized; there is no pipelining.
- Inbound large literals are memory-resident and there is no streaming FETCH
  API yet. APPEND can stream outbound message data. Logical responses have a
  configurable conservative input-size bound, although parsing still copies
  literal payloads into typed values.
- There is no built-in command/connect timeout policy; wrap operations in
  `tokio::time::timeout` when a deadline is required.
- `ENVELOPE`, `BODYSTRUCTURE`, and `NAMESPACE` use generic `Value` trees
  rather than typed structures.
- ESEARCH `ALL` results are bounded and expanded rather than preserved as a
  compact sequence-set.
- Extended LIST metadata, CONDSTORE/QRESYNC state tracking, multiappend, and
  automatic IDLE renewal are not implemented.

## Development verification

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo check --manifest-path fuzz/Cargo.toml
```

The fuzz workspace is cargo-fuzz-compatible. Corpus inputs are also used as
deterministic regression fixtures so malformed-input coverage runs in ordinary
local and CI test jobs.

## License

MIT
