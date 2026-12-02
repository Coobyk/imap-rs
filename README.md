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
- Core mailbox operations, UID operations, MOVE, streaming and multi-message APPEND, streaming FETCH, and IDLE
- Detailed operation metadata for unsolicited responses, `APPENDUID`, and
  `COPYUID`
- Typed RFC 2971 ID parameters with byte-preserving literal support
- Typed RFC 5258/RFC 9051 extended LIST command options and response metadata
- Typed NAMESPACE, ENVELOPE, and BODYSTRUCTURE representations
- RFC 5256 server-side SORT/THREAD commands with typed sort keys, threading
  algorithms, charset handling, and nested thread representations
- RFC 2087/RFC 9208 QUOTA commands, typed quota responses, 63-bit resource
  values, and forward-compatible unknown resource names
- Hand-written binary-safe protocol parser and command serializer
- Configurable logical-response and sequence-set expansion limits
- Configurable connect, command, and IDLE silence timeout policy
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

## Timeouts and cancellation

Network constructors have `_with_config` variants accepting `ClientConfig`.
Its timeouts are disabled by default and can be enabled independently:

```rust,no_run
# async fn example() -> imap_rs::Result<()> {
use imap_rs::{Client, ClientConfig};
use std::time::Duration;

let config = ClientConfig {
    connect_timeout: Some(Duration::from_secs(10)),
    command_timeout: Some(Duration::from_secs(30)),
    idle_timeout: Some(Duration::from_secs(60)),
    ..ClientConfig::default()
};
let mut client = Client::connect_tls_with_config("imap.example.com", 993, config).await?;
# client.logout().await?;
# Ok(())
# }
```

A command timeout is a protocol-safety watchdog, not a retryable error. If it
expires, the connection is poisoned because partially read or written command
state cannot be reconciled with the serialized wire protocol. This includes
APPEND and AUTHENTICATE continuation exchanges. A timeout does not prove that
the server did not execute the command, so blindly retrying non-idempotent
operations can duplicate their effects.

The IDLE timeout is different: it is a silence/heartbeat timeout while waiting
for the first byte of the next IDLE response. When it is returned,
logical-response assembly has not started and no response bytes have been
consumed. Racing bytes may remain buffered by the transport, but they are not
lost: IDLE remains active, and the caller may continue waiting or stop IDLE
normally. It does not automatically renew IDLE and does not bound completion
of a response after its first byte arrives.

Do not drop or cancel an in-flight operation future and then reuse the same
`Client`. Cancellation can occur after partial wire input or output whose exact
progress is unknowable. When caller-controlled cancellation is possible, treat
the connection as unusable unless the operation completed normally.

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

## IMAP ID extension

`id` and `id_detailed` implement RFC 2971 identification exchange with typed
`IdParameters` and ordered `IdField` values:

```rust,no_run
# async fn example(client: &mut imap_rs::Client) -> imap_rs::Result<()> {
use imap_rs::{IdField, IdParameters};

let client_id = IdParameters::list(vec![
    IdField::new("name", "imap-rs")?,
    IdField::new("version", "0.1.0")?,
    IdField::nil_value("support-url")?,
])?;
let operation = client.id_detailed(&client_id).await?;

match operation.value {
    None => println!("server completed ID without the optional untagged response"),
    Some(IdParameters::Nil) => println!("server explicitly sent ID NIL"),
    Some(IdParameters::List(fields)) => {
        for field in fields {
            println!("{} octets in an ID field", field.name.len());
        }
    }
}
# Ok(())
# }
```

Fields and values are byte strings because IMAP strings are CHAR8, not
necessarily Unicode. Command construction enforces RFC 2971's 30-octet field
limit, 1024-octet value limit, 30-pair list limit, NUL exclusion, and
case-insensitive duplicate-field prohibition. Printable ASCII strings use
exact quoted wire serialization; other non-NUL octets (including CR/LF,
controls, and non-UTF-8 data) use synchronizing literals. This preserves
IMAP4rev1 interoperability, remains valid in IMAP4rev2, and does not depend on
`LITERAL+`. Empty lists `()` are distinct from NIL, and an absent optional
untagged response is distinct from both.

RFC 2971 restricts ID data to human-oriented diagnostics and statistics. The
client exposes it faithfully but never uses it for feature negotiation,
workarounds, or other operational decisions. Identification data can reveal
implementation, operating-system, or contact details; send only information
the user intends to disclose. Servers advertise support with the `ID`
capability, but the client leaves that policy decision to the caller just as
it does for other extension commands.

## Extended LIST

`list_extended` and `list_extended_detailed` serialize RFC 5258/RFC 9051
extended LIST commands with typed selection and return options:

```rust,no_run
# async fn example(client: &mut imap_rs::Client) -> imap_rs::Result<()> {
use imap_rs::{ListReturnOption, ListSelectOption, StatusItem};

let operation = client
    .list_extended_detailed(
        &[ListSelectOption::Subscribed, ListSelectOption::RecursiveMatch],
        "",
        &["Archive/%"],
        &[
            ListReturnOption::Children,
            ListReturnOption::Status(vec![StatusItem::Messages, StatusItem::Unseen]),
        ],
    )
    .await?;

for mailbox in &operation.value {
    println!("{}: {:?}", mailbox.name, mailbox.extended);
}
# Ok(())
# }
```

Standard `SUBSCRIBED`, `REMOTE`, and `RECURSIVEMATCH` selection options and
standard `SUBSCRIBED`, `CHILDREN`, and `STATUS` return options are typed.
`RECURSIVEMATCH` is rejected unless a base selection option is present, as the
formal grammar requires. Extension options use `ListExtendedOption` and a
validated nested `ListExtendedOptionValue` tree, so extension atoms and
`option-value` parentheses are checked instead of being passed through as
opaque protocol fragments. Extension astrings are serialized in quoted form;
values that cannot be represented without a synchronizing literal (notably
control bytes) are rejected because this command builder remains literal-free.

The selection-option parentheses are always emitted, even when the list is
empty. This guarantees that `list_extended` uses extended semantics and cannot
accidentally invoke the basic-LIST empty-pattern hierarchy probe. Empty mailbox
patterns therefore have the extended behavior required by the RFCs: they are
ignored rather than treated as hierarchy probes. Multiple patterns use the RFC
5258 parenthesized form. IMAP4rev2 incorporates the extended options but only
accepts multiple patterns when the server also advertises `LIST-EXTENDED`.

Capability negotiation remains the caller's responsibility. IMAP4rev1 servers
must advertise `LIST-EXTENDED` before extended syntax is used, and rev1 use of
the STATUS return option additionally requires `LIST-STATUS` (RFC 5819);
IMAP4rev2 includes the standard STATUS return option. Use status items that
are valid for the negotiated revision and enabled extensions (for example,
`RECENT` is rev1-specific and `HIGHESTMODSEQ` belongs to CONDSTORE). Extension
options likewise require the capability defined by their extension.

When STATUS data is requested, the server interleaves untagged STATUS
responses with LIST responses. The simple `list_extended` method returns only
mailbox entries, consistent with `list`; `list_extended_detailed` preserves
the auxiliary STATUS responses and all other untagged events in wire order in
its command metadata, without inventing a client-side correlation that a race
or omitted STATUS response could make incorrect.

## Quotas

GETQUOTA, GETQUOTAROOT, and SETQUOTA implement the RFC 2087 quota wire format
with the RFC 9208 update used by modern IMAP4rev1 and IMAP4rev2 servers. In
particular, resource usage and limits are unsigned 63-bit `number64` values;
`MAX_QUOTA_VALUE` is the largest representable value. `STORAGE`, `MESSAGE`,
`MAILBOX`, and `ANNOTATION-STORAGE` are typed explicitly, while unknown or
future resource names are retained as `QuotaResourceName::Extension` with
their original capitalization instead of being discarded.

```rust,no_run
# async fn example(client: &mut imap_rs::Client) -> imap_rs::Result<()> {
use imap_rs::{QuotaLimit, QuotaResourceName};

let roots = client.get_quota_root("INBOX").await?;
for root in &roots.roots {
    if let Some(quota) = roots.quota_for_root(root) {
        println!("quota root {root:?}: {:?}", quota.resources);
    }
}

let quota = client.get_quota("").await?;
println!("default root has {} resource entries", quota.resources.len());

// SETQUOTA is complete replacement, not a patch. This example removes every
// pre-existing resource limit except STORAGE.
let limits = [QuotaLimit::new(QuotaResourceName::Storage, 512)?];
let returned = client.set_quota("", &limits).await?;
println!("server returned {} quota response(s)", returned.len());
# Ok(())
# }
```

`get_quota_root` returns `MailboxQuotas`, preserving the distinction between
“no quota roots apply” (an empty `roots` vector) and “a root exists but has no
resource limits” (a QUOTA response with an empty resource list). RFC 9208's
formal grammar originally omitted the empty-resource-list case even though its
normative response text and RFC 2087 both require it; the parser follows the
verified erratum and accepts empty lists. QUOTA and QUOTAROOT response data is
also exposed as typed `UntaggedResponse::Quota` and
`UntaggedResponse::QuotaRoot` events in detailed metadata. `OVERQUOTA` is a
typed response code, and `StatusItem::DeletedStorage` serializes the RFC 9208
`DELETED-STORAGE` status item.

Capability negotiation remains the caller's responsibility. `QUOTA` identifies
the legacy RFC 2087 extension, RFC 9208 resource support is advertised as
`QUOTA=RES-<resource>`, and SETQUOTA additionally requires `QUOTASET`. A bare
`QUOTA` capability alone does not promise the RFC 9208 resource types,
`OVERQUOTA`, `DELETED`/`DELETED-STORAGE`, or acceptance of limits beyond the
legacy 32-bit range; those require the applicable `QUOTA=RES-*` capabilities.
The client parses the interoperable RFC 9208 superset but deliberately does not
narrow or reject otherwise valid input based on capabilities it has not been
told to enforce. Resource values are informational rather than portable
capacity predictions: usage need not be proportional or comparable across
roots, and STORAGE may include metadata or compression effects.

SETQUOTA has several deliberately visible semantics:

- It replaces the root's complete limit set. Resources omitted from the command
  are discarded on success; an empty list requests removal of all limits.
- Servers may round values to implementation granularity or reject attempts to
  change system-imposed limits. Therefore tagged OK does not prove that the
  exact requested integers were installed. Inspect returned QUOTA responses or
  issue GETQUOTA when that distinction matters.
- QUOTA responses to SETQUOTA are optional, so an empty returned vector is not
  a failure. Multiple responses are preserved in wire order.
- RFC 9208 does not define per-resource partial-success or atomicity semantics.
  A tagged NO may be accompanied by a QUOTA response describing unchanged or
  current state. Like other high-level APIs, `set_quota_detailed` reports a
  failed command as an error rather than returning failure metadata; use the
  low-level `execute` escape hatch if a deployment needs to inspect QUOTA data
  accompanying a failed SETQUOTA.
- Quota usage can reveal confidential information about other users, and a
  privileged user can impair shared mailboxes by setting an artificially small
  limit. Servers normally enforce authentication/authorization policy (with
  RFC 4314 ACLs, administrative rights for SETQUOTA); this client neither
  bypasses nor weakens those checks.

## Search results

`search` and `uid_search` are compatibility conveniences returning
`Vec<u32>`. When a server uses extended ESEARCH results, these methods expand
numeric `ALL` sequence-sets at the client edge using the configured expansion
limit. They fail closed for wildcard endpoints (`*`) because those endpoints
cannot be resolved without authoritative mailbox state. Conversion failures
occur after the tagged completion has been consumed and do not poison the
connection.

Use `search_response` or `uid_search_response` for the faithful representation.
These methods return `Option<SearchResponse>`: legacy SEARCH vectors are
preserved, while ESEARCH data retains MIN/MAX/ALL/COUNT fields and keeps `ALL`
as a compact `SequenceSet` without allocation proportional to its cardinality.
When individual numbers are explicitly needed, use
`SequenceSet::expand_bounded`; callers that know the correct contextual value
of `*` can use `SequenceSet::expand_with_star`. SEARCH/ESEARCH result ordering
is not a protocol guarantee.

This client is serialized and does not use a background reader. Therefore,
server data sent while no command or IDLE operation is being read cannot be
observed until a later read. Within one command, solicited and unsolicited
`FETCH` responses cannot always be classified perfectly.

## Server-side SORT and THREAD

RFC 5256 sorting and threading are exposed through typed command inputs rather
than concatenated command strings. Sort programs use `SortKey` and
`SortCriterion` (including per-key `REVERSE` ordering), charset names use the
validated `Charset` type, and threading algorithms use `ThreadAlgorithm`. In
addition to `ORDEREDSUBJECT` and `REFERENCES`, `ThreadAlgorithm::extension`
can serialize another IANA-registered algorithm advertised by the server in a
`THREAD=<algorithm>` capability.

```rust,no_run
# async fn example(client: &mut imap_rs::Client) -> imap_rs::Result<()> {
use imap_rs::{Charset, SortCriterion, SortKey, ThreadAlgorithm};

let utf8 = Charset::new("UTF-8")?;
let sorted = client
    .sort(
        &[
            SortCriterion::ascending(SortKey::Subject),
            SortCriterion::descending(SortKey::Date),
        ],
        &utf8,
        "UNSEEN",
    )
    .await?;
println!("matching sequence numbers in sort order: {:?}", sorted.numbers);

let threads = client
    .uid_thread(&ThreadAlgorithm::References, &utf8, "UID 1:*")
    .await?;
println!("UID thread branches: {threads:?}");
# Ok(())
# }
```

The charset argument is mandatory for these RFC 5256 commands, including under
IMAP4rev2. Returned identifiers intentionally depend on the command form:
`sort` and `thread` return message sequence numbers, while `uid_sort` and
`uid_thread` return UIDs. The UID forms do **not** reinterpret search-criteria
sequence sets as UIDs: a bare sequence-set key still contains message sequence
numbers, and the `UID` search key is required to select by UID. Every method
also has a `_detailed` variant that pairs the typed result with complete
untagged-response metadata.

`ThreadBranch` mirrors the RFC 5256 thread-list wire structure. Its `members`
chain contains successive parent/child numbers, while `nested` contains the
sibling sub-thread split below the final member. An empty `members` list
represents an absent or non-matching parent whose nested branches are siblings.
Malformed nesting, empty thread lists, single-child nested splits, zero or
overflowing numbers, and nesting beyond the parser's resource limit are
rejected instead of being reinterpreted.

When CONDSTORE's MODSEQ search criterion is used with SORT or UID SORT and the
result is non-empty, the RFC 7162 `(MODSEQ n)` suffix is parsed into
`SortResult.modseq`. THREAD responses are deliberately unchanged by CONDSTORE.
The ESORT extension is not implemented; base SORT/THREAD results remain in
their typed SORT/THREAD response forms. Search-criteria arguments use the
crate's existing single-line inline protocol-fragment representation and are
structurally validated for injection, quoting, balancing, control characters,
and literal use before serialization.

## CONDSTORE and QRESYNC synchronization

CONDSTORE and QRESYNC protocol primitives are available without weakening the
serialized-command architecture:

- `select_condstore` and `examine_condstore` enable CONDSTORE while opening a
  mailbox.
- `select_qresync` and `examine_qresync` accept compact `QResyncSelection`
  parameters, including known UID and sequence-match sets.
- `fetch_changedsince` and `uid_fetch_changedsince` serialize the
  CHANGEDSINCE modifier; the UID variant can request VANISHED expunge data.
- `store_unchangedsince` and `uid_store_unchangedsince` perform conditional
  flag updates and expose conflict UID sets through `CommandResult::modified`.
- `StatusItem::HighestModSeq` serializes the HIGHESTMODSEQ STATUS request.
- `HIGHESTMODSEQ`, `NOMODSEQ`, SEARCH/ESEARCH MODSEQ values, per-message
  MODSEQ FETCH items, and VANISHED responses are parsed into typed values.
  VANISHED UID sets remain compact `SequenceSet` values and are not expanded
  implicitly.

The client also maintains `selected_mailbox_state`, a passive snapshot of the
last authoritative mailbox state observed in SELECT/EXAMINE and subsequent
command or IDLE events. That passive snapshot uses only server-supplied
mailbox-level HIGHESTMODSEQ response codes. Failed commands retain their typed
tagged response code in `Error::CommandFailed`, so conditional STORE callers can
inspect MODIFIED even when the tagged status is NO.

The `sync` module adds caller-owned foundational cache reconciliation rather
than a hidden or automatic cache:

- `UidMap` maintains the one-based sequence-to-UID mapping with an explicit
  entry limit. EXISTS growth appends unknown slots; FETCH UID evidence records
  or validates them; EXPUNGE applies immediate renumbering; live VANISHED
  removes visible UIDs; and VANISHED (EARLIER) removes only explicitly known
  cached UIDs. `UidMap::rebase_after_qresync` applies the required historical-
  removal-before-current-EXISTS ordering for a complete stale map after
  SELECT/EXAMINE (QRESYNC). Ambiguous or contradictory evidence is rejected
  instead of repaired by inference.
- `UidMapEvent` extracts positional events from untagged responses and
  `UidMap::apply_batch` applies complete live wire-order batches
  transactionally. VANISHED (EARLIER) is intentionally handled separately as
  historical resynchronization data.
- `UidMap::known_uid_set`, `UidMap::sequence_match_data`, and
  `UidMap::qresync_selection` construct compact QRESYNC inputs without
  expanding them implicitly.
- `HighestModSeqTracker` implements the RFC 7162 tagged-command-boundary
  algorithm. An explicit HIGHESTMODSEQ response wins even when lower than a
  per-message MODSEQ value, which is required when a VANISHED report with a
  lower mod-sequence is delayed. Per-message MODSEQ values can advance only an
  existing authoritative baseline at a batch boundary and never create one.

These primitives do not store flags, envelopes, bodies, or cache policy. The
application owns UIDVALIDITY validation and persistence: after a UIDVALIDITY
change it must discard the old UID map and HIGHESTMODSEQ epoch, and after
NOMODSEQ it must discard cached mod-sequence state for that mailbox. Events
must be applied in wire order and only to the mailbox epoch they belong to;
events before a QRESYNC CLOSED response code belong to the previously selected
mailbox. Reconciliation errors mean the mapping must be discarded or fully
resynchronized. Sparse sequence-match samples reduce bandwidth but provide
less positional evidence, so exact cache reconstruction may require dense
match data or explicit UID FETCH validation. QRESYNC must be enabled with
`ENABLE` before using QRESYNC SELECT/EXAMINE parameters, as required by
RFC 7162.

## Streaming FETCH literals

`fetch_streaming`, `uid_fetch_streaming`, and their `_detailed` variants
deliver direct `BODY[...]`, `BINARY[...]`, `RFC822`, `RFC822.HEADER`, and
`RFC822.TEXT` literal payloads incrementally through a synchronous callback.
The parsed `FetchResponse` still describes the message structure, but streamed
literals are represented as empty byte strings so large payloads are not
retained in memory. Inline literals in non-body positions remain materialized
and count against the configured logical-response memory limit.

Chunks carry the message sequence number, wire item name, literal8 flag,
declared length, offset, and bytes. They are emitted in wire order and may be
split differently across network fragmentation. Because streaming necessarily
exposes bytes before the end of the logical response, already-delivered chunks
are provisional: malformed trailing syntax, a tagged failure, or a transport
error can still make the operation fail. Write provisional output to temporary
storage and commit it only after the method returns successfully.

The callback must not block the async runtime. Use a channel or another
handoff when writing to an asynchronous sink. As with other operations, do not
cancel the in-flight future and then reuse the same `Client`; configure a
command timeout when a protocol-safety watchdog is needed.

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
- Streaming FETCH covers direct body/binary literals. Literals nested inside
  ENVELOPE/BODYSTRUCTURE or extension data, large quoted strings, and command-
  level metadata remain memory-resident and bounded by the configured
  logical-response limit; parsing still copies retained literals into typed
  values.
- Automatic IDLE renewal is not implemented; use the nonfatal IDLE silence
  timeout or application-level scheduling to stop and reissue IDLE.
- Application-level cache storage/policy (metadata and body synchronization,
  persistence, and orchestration) and multiappend are not implemented.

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
