<img src="assets/icon.svg" width="64" height="64" alt="">

# imap-rs

A dependency-conscious asynchronous IMAP client implemented in Rust from scratch.

The crate implements the IMAP wire protocol itself rather than wrapping an
existing IMAP protocol crate. It is designed for IMAP4rev1 interoperability
while understanding modern IMAP4rev2 (RFC 9051) behavior.

## Goals

- Tokio-first asynchronous client API
- Strict TLS validation, including implicit TLS and STARTTLS upgrade
- LOGIN, SASL PLAIN, OAUTHBEARER, XOAUTH2, and SASL initial-response support
- Core mailbox operations, UID operations, MOVE, and IDLE
- Hand-written protocol parser and command serializer
- Minimal runtime/TLS dependencies and no existing IMAP implementation crates
- Rigorous local parser, command, and client state-machine tests

## Example

```rust,no_run
use imap_rs::{Client, SequenceSet};

#[tokio::main]
async fn main() -> imap_rs::Result<()> {
    let mut client = Client::connect_tls("imap.example.com", 993).await?;
    client.login("alice@example.com", "secret").await?;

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

## Mailbox names

IMAP4rev2 uses UTF-8 mailbox names, so Unicode names can be passed directly to
mailbox APIs when speaking rev2. For IMAP4rev1 interoperability, encode them
with `imap_rs::mutf7::encode` first and decode returned names with
`imap_rs::mutf7::decode`.

## Status

This is an early implementation. The public API should be treated as unstable
until version 0.2 or later. IMAP4rev1 compatibility is a first-class concern;
IMAP4rev2 negotiation and behavior are implemented incrementally.

## License

MIT
