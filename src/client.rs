use crate::error::{Error, Result};
use crate::limits::ProtocolLimits;
use crate::response::{Response, UntaggedResponse};
use crate::transport::{
    BoxedStream, BufferedStream, LiteralChunk, LiteralHeader, LiteralStreamHandler,
    read_logical_response_with_limit, read_logical_response_with_streaming_literals,
};
use crate::types::{
    AppendLiteralKind, Charset, FetchResponse, IdParameters, ListReturnOption, ListSelectOption,
    MailboxInfo, MailboxQuotas, MailboxStatus, NamespaceResponse, QResyncSelection, Quota,
    QuotaLimit, ResponseCode, SearchResponse, SequenceSet, SortCriterion, SortResult, Status,
    StatusItem, ThreadAlgorithm, ThreadBranch,
};
use std::collections::VecDeque;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufStream};
use tokio::net::TcpStream;
use tokio::time::timeout as tokio_timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig as RustlsClientConfig, RootCertStore};

#[derive(Debug, Clone, PartialEq)]
pub struct CommandResult {
    pub status: Status,
    pub code: Option<ResponseCode>,
    pub text: String,
    pub responses: Vec<UntaggedResponse>,
}

/// Typed form of a single-message APPENDUID response code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppendUid {
    pub uid_validity: u32,
    pub uid: u32,
}

/// Typed form of a MULTIAPPEND APPENDUID response code.
///
/// `uid_set` preserves the compact wire representation exactly. It is not
/// expanded locally, avoiding unbounded memory use for malicious or malformed
/// ranges; protocol syntax is still validated by the response parser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppendUidSet {
    pub uid_validity: u32,
    pub uid_set: String,
}

/// Typed form of a COPYUID response code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyUid {
    pub uid_validity: u32,
    pub source_uids: String,
    pub destination_uids: String,
}

/// One incremental chunk of a streamed FETCH body literal.
///
/// `item` is the wire item name that carried the literal (for example
/// `BODY[TEXT]` or `BINARY[2]`, including a partial-range suffix when present).
/// `declared_len` is the complete literal length, while `offset` is the
/// zero-based position of `bytes` within that literal. Chunks for one literal
/// are delivered in order; literals from multiple FETCH responses retain wire
/// order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchChunk<'a> {
    pub sequence_number: u32,
    pub item: String,
    pub literal8: bool,
    pub declared_len: usize,
    pub offset: usize,
    pub bytes: &'a [u8],
}

enum AppendData<'a> {
    Bytes(&'a [u8]),
    Reader {
        len: usize,
        reader: &'a mut (dyn AsyncRead + Unpin + Send + 'a),
    },
}

enum AppendContinuation {
    Ready,
    Rejected {
        status: Status,
        code: Option<ResponseCode>,
        text: String,
    },
}

/// One message in a MULTIAPPEND command.
///
/// Messages are serialized and transmitted in the order supplied to
/// [`Client::append_multi`]. By default a message uses a synchronizing
/// ordinary literal, which is interoperable with IMAP4rev1 and IMAP4rev2.
///
/// Ordinary IMAP literals exclude NUL octets. In-memory ordinary messages are
/// rejected locally if they contain NUL. A streaming ordinary reader cannot be
/// scanned ahead of time, so the caller must either guarantee that it does not
/// produce NUL or select [`AppendMessage::with_literal8`]. Literal8 requires
/// the server BINARY capability.
///
/// [`AppendMessage::with_non_synchronizing_literal`] is an explicit opt-in for
/// in-memory messages. Streamed messages always use synchronizing literals:
/// otherwise a server rejection could arrive while the client is blocked in an
/// application reader, with no safe way to cancel the partially written literal
/// on this serialized transport.
pub struct AppendMessage<'a> {
    flags: &'a [&'a str],
    internal_date: Option<&'a str>,
    data: AppendData<'a>,
    literal_kind: AppendLiteralKind,
    non_synchronizing: bool,
}

impl<'a> AppendMessage<'a> {
    /// Use in-memory bytes as one APPEND message payload.
    pub fn bytes(flags: &'a [&'a str], internal_date: Option<&'a str>, bytes: &'a [u8]) -> Self {
        Self {
            flags,
            internal_date,
            data: AppendData::Bytes(bytes),
            literal_kind: AppendLiteralKind::Literal,
            non_synchronizing: false,
        }
    }

    /// Stream exactly `message_len` bytes from `reader` as one APPEND payload.
    ///
    /// Bytes beyond the advertised length remain unread. If the reader ends or
    /// fails before the advertised length after the server has accepted the
    /// literal, the partially written command cannot be completed safely; the
    /// connection is poisoned and closed.
    pub fn reader<R>(
        flags: &'a [&'a str],
        internal_date: Option<&'a str>,
        message_len: usize,
        reader: &'a mut R,
    ) -> Self
    where
        R: AsyncRead + Unpin + Send + 'a,
    {
        Self {
            flags,
            internal_date,
            data: AppendData::Reader {
                len: message_len,
                reader,
            },
            literal_kind: AppendLiteralKind::Literal,
            non_synchronizing: false,
        }
    }

    /// Use the BINARY extension's literal8 representation for this payload.
    ///
    /// Literal8 permits arbitrary octets, including NUL. The server must
    /// advertise BINARY; IMAP4rev2 does not fold the APPEND side of BINARY
    /// into its base feature set.
    pub fn with_literal8(mut self) -> Self {
        self.literal_kind = AppendLiteralKind::Literal8;
        self
    }

    /// Use a non-synchronizing literal for this in-memory payload.
    ///
    /// This is valid only when the server permits non-synchronizing literals
    /// (IMAP4rev2, LITERAL+, or LITERAL-; LITERAL- and base IMAP4rev2 impose a
    /// 4096-octet limit). Literal8 conservatively requires explicit LITERAL+
    /// or LITERAL- support in addition to BINARY. Streamed messages
    /// intentionally reject this mode so a blocked reader cannot deadlock a
    /// command after an early server rejection.
    pub fn with_non_synchronizing_literal(mut self) -> Self {
        self.non_synchronizing = true;
        self
    }

    fn len(&self) -> usize {
        match &self.data {
            AppendData::Bytes(bytes) => bytes.len(),
            AppendData::Reader { len, .. } => *len,
        }
    }
}

impl CommandResult {
    /// All untagged responses observed while the command was executing.
    ///
    /// EXPUNGE entries in this sequence always contain message sequence
    /// numbers, never UIDs, even when the command was UID EXPUNGE or UID MOVE.
    pub fn events(&self) -> &[UntaggedResponse] {
        &self.responses
    }

    /// Whether the server sent an untagged BYE during this command.
    ///
    /// BYE means that the server is closing the connection. The client poisons
    /// the connection after such a result, so later commands fail locally.
    pub fn server_closed(&self) -> bool {
        self.responses.iter().any(is_untagged_bye)
    }

    /// Response codes in the order they were received: untagged status codes
    /// first, followed by the tagged completion code when present.
    pub fn response_codes(&self) -> Vec<&ResponseCode> {
        let mut codes: Vec<&ResponseCode> = self
            .responses
            .iter()
            .filter_map(|response| match response {
                UntaggedResponse::Status {
                    code: Some(code), ..
                } => Some(code),
                _ => None,
            })
            .collect();
        if let Some(code) = &self.code {
            codes.push(code);
        }
        codes
    }

    /// UID set from the first MODIFIED response code observed during the command.
    ///
    /// MODIFIED identifies messages whose metadata changed since a conditional
    /// STORE's UNCHANGEDSINCE mod-sequence, causing the update to be rejected.
    pub fn modified(&self) -> Option<&str> {
        self.response_codes()
            .into_iter()
            .find_map(|code| match code {
                ResponseCode::Modified(uid_set) => Some(uid_set.as_str()),
                _ => None,
            })
    }

    /// The first APPENDUID response code observed during the command.
    pub fn append_uid(&self) -> Option<AppendUid> {
        self.response_codes()
            .into_iter()
            .find_map(|code| match code {
                ResponseCode::AppendUid { uid_validity, uid } => Some(AppendUid {
                    uid_validity: *uid_validity,
                    uid: *uid,
                }),
                _ => None,
            })
    }

    /// The first MULTIAPPEND APPENDUID response code observed during the command.
    ///
    /// The returned UID set retains the server's compact wire representation.
    /// Use [`CommandResult::append_uid`] instead for the single-UID form.
    pub fn append_uid_set(&self) -> Option<AppendUidSet> {
        self.response_codes()
            .into_iter()
            .find_map(|code| match code {
                ResponseCode::AppendUidSet {
                    uid_validity,
                    uid_set,
                } => Some(AppendUidSet {
                    uid_validity: *uid_validity,
                    uid_set: uid_set.clone(),
                }),
                _ => None,
            })
    }

    /// The first COPYUID response code observed during the command.
    pub fn copy_uid(&self) -> Option<CopyUid> {
        self.response_codes()
            .into_iter()
            .find_map(|code| match code {
                ResponseCode::CopyUid {
                    uid_validity,
                    source_uids,
                    destination_uids,
                } => Some(CopyUid {
                    uid_validity: *uid_validity,
                    source_uids: source_uids.clone(),
                    destination_uids: destination_uids.clone(),
                }),
                _ => None,
            })
    }

    /// Message sequence numbers reported by EXPUNGE responses.
    ///
    /// These values are never UIDs. This is especially important for UID
    /// EXPUNGE and UID MOVE: their UID semantics apply only to the command's
    /// input UID set, not to EXPUNGE response values.
    pub fn expunge_sequence_numbers(&self) -> Vec<u32> {
        self.responses
            .iter()
            .filter_map(|response| match response {
                UntaggedResponse::Expunge(sequence_number) => Some(*sequence_number),
                _ => None,
            })
            .collect()
    }
}

/// A high-level operation value paired with the complete metadata for the
/// command that produced it.
///
/// High-level methods ending in `_detailed` return this type. Their shorter
/// counterparts are compatibility conveniences that return only `value`.
/// `metadata` retains every untagged response observed while the command was
/// executing, including unsolicited FETCH, EXISTS/RECENT, EXPUNGE, CAPABILITY,
/// ENABLED, and connection-close information. This serialized client has no
/// background reader, so untagged data sent by the server while no command is
/// being read cannot be observed until a later command reads it.
#[derive(Debug, Clone, PartialEq)]
pub struct OperationResult<T> {
    pub value: T,
    pub metadata: CommandResult,
}

impl<T> OperationResult<T> {
    pub fn new(value: T, metadata: CommandResult) -> Self {
        Self { value, metadata }
    }

    pub fn into_parts(self) -> (T, CommandResult) {
        (self.value, self.metadata)
    }

    pub fn map<U>(self, map: impl FnOnce(T) -> U) -> OperationResult<U> {
        OperationResult {
            value: map(self.value),
            metadata: self.metadata,
        }
    }
}

/// Connection and protocol-operation configuration.
///
/// A `None` timeout disables that timeout and preserves the behavior of the
/// original constructor or method. Timeout durations of zero are accepted and
/// therefore may time out immediately; most callers should use positive values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ClientConfig {
    /// Memory-use limits applied while reading and processing responses.
    pub protocol_limits: ProtocolLimits,
    /// Maximum duration of a network constructor. For TLS constructors this
    /// includes TCP connection establishment, TLS negotiation, and the server
    /// greeting. For STARTTLS it also includes STARTTLS negotiation and the
    /// post-upgrade CAPABILITY refresh.
    pub connect_timeout: Option<Duration>,
    /// Maximum duration of one command from its first write through its tagged
    /// completion. APPEND and AUTHENTICATE continuation exchanges are included.
    /// Because partially consumed wire state cannot be resumed, a command
    /// timeout poisons the connection and later commands fail locally.
    pub command_timeout: Option<Duration>,
    /// Maximum silence tolerated by `idle_next` while waiting for the first
    /// byte of the next response. When this timeout is returned,
    /// logical-response assembly has not started and no response bytes have
    /// been consumed. Racing bytes may remain buffered by the transport, but
    /// they are not lost: IDLE remains active, and the caller may continue
    /// waiting or stop IDLE normally.
    ///
    /// This is a silence/heartbeat timeout, not automatic IDLE renewal and not
    /// a bound on completing a response after its first byte has arrived.
    pub idle_timeout: Option<Duration>,
}

/// The IMAP protocol revision currently known to be active on a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImapRevision {
    /// No revision capability has been observed yet.
    Unknown,
    /// IMAP4rev1 behavior is active. When both revisions are advertised, this
    /// remains the active revision until IMAP4rev2 is enabled explicitly.
    Rev1,
    /// IMAP4rev2 behavior is active, either because only IMAP4rev2 was
    /// advertised or because IMAP4rev2 was enabled explicitly.
    Rev2,
}

/// A point-in-time snapshot of capability and revision state known by the client.
///
/// `advertised` capabilities are the most recent CAPABILITY data received on the
/// current transport. `enabled` capabilities are additional extensions explicitly
/// activated with ENABLE. A snapshot created or refreshed after STARTTLS or
/// implicit TLS has `is_tls() == true`; pre-TLS capability data is discarded
/// during a STARTTLS upgrade and is never reused as post-TLS state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilitySnapshot {
    advertised: Vec<String>,
    enabled: Vec<String>,
    revision: ImapRevision,
    tls: bool,
}

impl CapabilitySnapshot {
    fn new(tls: bool) -> Self {
        Self {
            advertised: Vec::new(),
            enabled: Vec::new(),
            revision: ImapRevision::Unknown,
            tls,
        }
    }

    /// Capabilities most recently advertised by the server on this transport.
    pub fn advertised(&self) -> &[String] {
        &self.advertised
    }

    /// Capabilities explicitly enabled with a successful ENABLE command.
    pub fn enabled(&self) -> &[String] {
        &self.enabled
    }

    /// The currently known active IMAP revision.
    pub fn revision(&self) -> ImapRevision {
        self.revision
    }

    /// Whether this capability state belongs to a TLS-protected transport.
    pub fn is_tls(&self) -> bool {
        self.tls
    }

    /// Whether a capability is advertised or explicitly enabled.
    pub fn supports(&self, capability: &str) -> bool {
        contains_capability(&self.advertised, capability)
            || contains_capability(&self.enabled, capability)
    }

    /// Whether an AUTHENTICATE initial response is known to be permitted.
    ///
    /// IMAP4rev2 includes the initial-response feature in its base semantics.
    /// For IMAP4rev1 or unknown-revision sessions, the SASL-IR capability is
    /// required before sending the response inline.
    pub fn supports_sasl_ir(&self) -> bool {
        self.revision == ImapRevision::Rev2 || contains_capability(&self.advertised, "SASL-IR")
    }

    fn has_advertised(&self, capability: &str) -> bool {
        contains_capability(&self.advertised, capability)
    }

    fn replace_advertised(&mut self, capabilities: Vec<String>) {
        self.advertised = capabilities;
        self.revision = infer_revision(&self.advertised, &self.enabled);
    }

    fn note_enabled(&mut self, capabilities: &[String]) {
        for capability in capabilities {
            if !contains_capability(&self.enabled, capability) {
                self.enabled.push(capability.clone());
            }
        }
        self.revision = infer_revision(&self.advertised, &self.enabled);
    }

    fn clear(&mut self) {
        self.advertised.clear();
        self.enabled.clear();
        self.revision = ImapRevision::Unknown;
    }
}

fn contains_capability(capabilities: &[String], expected: &str) -> bool {
    capabilities
        .iter()
        .any(|capability| capability.eq_ignore_ascii_case(expected))
}

fn infer_revision(advertised: &[String], enabled: &[String]) -> ImapRevision {
    let rev1_advertised = contains_capability(advertised, "IMAP4rev1");
    let rev2_advertised = contains_capability(advertised, "IMAP4rev2");

    if contains_capability(enabled, "IMAP4rev2") || (rev2_advertised && !rev1_advertised) {
        ImapRevision::Rev2
    } else if rev1_advertised {
        ImapRevision::Rev1
    } else {
        ImapRevision::Unknown
    }
}

struct ActiveFetchLiteral {
    index: usize,
    sequence_number: u32,
    item: String,
    literal8: bool,
    declared_len: usize,
}

struct FetchStreamHandler<'a, F> {
    on_chunk: &'a mut F,
    sequence_number: Option<u32>,
    active: Option<ActiveFetchLiteral>,
}

impl<'a, F> FetchStreamHandler<'a, F> {
    fn new(on_chunk: &'a mut F) -> Self {
        Self {
            on_chunk,
            sequence_number: None,
            active: None,
        }
    }
}

impl<F> LiteralStreamHandler for FetchStreamHandler<'_, F>
where
    F: for<'chunk> FnMut(FetchChunk<'chunk>) -> Result<()>,
{
    fn disposition(&mut self, header: LiteralHeader<'_>) -> Result<bool> {
        if let Some(sequence_number) = fetch_response_sequence(header.context) {
            self.sequence_number = Some(sequence_number);
        }
        let Some(sequence_number) = self.sequence_number else {
            self.active = None;
            return Ok(false);
        };
        let Some(item) = trailing_context_token(header.context) else {
            self.active = None;
            return Ok(false);
        };
        if !is_streaming_fetch_item(&item) {
            self.active = None;
            return Ok(false);
        }
        if header.literal8 && !is_binary_fetch_item(&item) {
            return Err(Error::Protocol(
                "literal8 is not valid for BODY or RFC822 FETCH data".into(),
            ));
        }

        self.active = Some(ActiveFetchLiteral {
            index: header.index,
            sequence_number,
            item,
            literal8: header.literal8,
            declared_len: header.declared_len,
        });
        Ok(true)
    }

    fn chunk(&mut self, chunk: LiteralChunk<'_>) -> Result<()> {
        let Some(active) = self.active.as_ref() else {
            return Ok(());
        };
        if active.index != chunk.index {
            return Ok(());
        }
        (self.on_chunk)(FetchChunk {
            sequence_number: active.sequence_number,
            item: active.item.clone(),
            literal8: active.literal8,
            declared_len: active.declared_len,
            offset: chunk.offset,
            bytes: chunk.bytes,
        })
    }
}

fn fetch_response_sequence(context: &[u8]) -> Option<u32> {
    let rest = context.strip_prefix(b"* ")?;
    let digit_len = rest.iter().take_while(|byte| byte.is_ascii_digit()).count();
    if digit_len == 0 {
        return None;
    }
    let sequence_number = std::str::from_utf8(&rest[..digit_len])
        .ok()?
        .parse::<u32>()
        .ok()?;
    if sequence_number == 0 {
        return None;
    }
    let after_number = rest.get(digit_len..)?;
    if after_number.first() != Some(&b' ') {
        return None;
    }
    let after_spaces = skip_ascii_spaces(after_number);
    if after_spaces.len() < 5 || !after_spaces[..5].eq_ignore_ascii_case(b"FETCH") {
        return None;
    }
    match after_spaces.get(5) {
        None | Some(b' ') | Some(b'(') => Some(sequence_number),
        _ => None,
    }
}

fn skip_ascii_spaces(mut input: &[u8]) -> &[u8] {
    while input.first() == Some(&b' ') {
        input = &input[1..];
    }
    input
}

fn trailing_context_token(context: &[u8]) -> Option<String> {
    let mut token_start = None;
    let mut last_token = None;
    let mut bracket_depth = 0_usize;
    let mut quoted = false;
    let mut escaped = false;

    for (index, byte) in context.iter().copied().enumerate() {
        if quoted {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                quoted = false;
            }
            continue;
        }

        match byte {
            b'"' if bracket_depth > 0 => quoted = true,
            b'[' => {
                bracket_depth += 1;
                if token_start.is_none() {
                    token_start = Some(index);
                }
            }
            b']' => {
                bracket_depth = bracket_depth.saturating_sub(1);
                if token_start.is_none() {
                    token_start = Some(index);
                }
            }
            b' ' | b'\t' | b'(' | b')' if bracket_depth == 0 => {
                if let Some(start) = token_start.take() {
                    last_token = Some((start, index));
                }
            }
            _ => {
                if token_start.is_none() {
                    token_start = Some(index);
                }
            }
        }
    }
    if let Some(start) = token_start {
        last_token = Some((start, context.len()));
    }

    let (start, end) = last_token?;
    if start == end {
        return None;
    }
    std::str::from_utf8(&context[start..end])
        .ok()
        .map(str::to_owned)
}

fn normalized_fetch_item(item: &str) -> String {
    let upper = item.trim().to_ascii_uppercase();
    if upper.ends_with('>')
        && let (Some(close), Some(open)) = (upper.rfind(']'), upper.rfind('<'))
        && open > close
    {
        return upper[..open].to_owned();
    }
    upper
}

fn is_streaming_fetch_item(item: &str) -> bool {
    let base = normalized_fetch_item(item);
    matches!(base.as_str(), "RFC822" | "RFC822.HEADER" | "RFC822.TEXT")
        || ((base.starts_with("BODY[")
            || base.starts_with("BODY.PEEK[")
            || base.starts_with("BINARY[")
            || base.starts_with("BINARY.PEEK["))
            && base.ends_with(']'))
}

fn is_binary_fetch_item(item: &str) -> bool {
    let base = normalized_fetch_item(item);
    base.starts_with("BINARY[") || base.starts_with("BINARY.PEEK[")
}

pub struct Client {
    inner: InnerClient,
}

struct InnerClient {
    stream: BufferedStream,
    tag_counter: u64,
    idle_tag: Option<String>,
    pending_untagged: VecDeque<UntaggedResponse>,
    preauthenticated: bool,
    capability_snapshot: CapabilitySnapshot,
    mailbox_state: Option<MailboxStatus>,
    limits: ProtocolLimits,
    command_timeout: Option<Duration>,
    idle_timeout: Option<Duration>,
    poisoned: bool,
}

impl InnerClient {
    fn new(stream: BoxedStream) -> Self {
        Self::with_transport_security(stream, false)
    }

    fn new_tls(stream: BoxedStream) -> Self {
        Self::with_transport_security(stream, true)
    }

    fn with_transport_security(stream: BoxedStream, tls: bool) -> Self {
        Self {
            stream: BufStream::new(stream),
            tag_counter: 0,
            idle_tag: None,
            pending_untagged: VecDeque::new(),
            preauthenticated: false,
            capability_snapshot: CapabilitySnapshot::new(tls),
            mailbox_state: None,
            limits: ProtocolLimits::default(),
            command_timeout: None,
            idle_timeout: None,
            poisoned: false,
        }
    }

    fn apply_config(&mut self, config: ClientConfig) {
        self.limits = config.protocol_limits;
        self.command_timeout = config.command_timeout;
        self.idle_timeout = config.idle_timeout;
    }

    fn poison_after_timeout(&mut self) {
        self.poisoned = true;
    }

    fn next_tag(&mut self) -> String {
        self.tag_counter = self.tag_counter.wrapping_add(1);
        format!("A{:06}", self.tag_counter)
    }

    fn ensure_writable(&self) -> Result<()> {
        if self.poisoned {
            Err(Error::Protocol(
                "connection is closed or its protocol state is unusable".into(),
            ))
        } else {
            Ok(())
        }
    }

    async fn write_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        self.ensure_writable()?;
        if let Err(error) = self.stream.write_all(bytes).await {
            self.poisoned = true;
            return Err(error.into());
        }
        if let Err(error) = self.stream.flush().await {
            self.poisoned = true;
            return Err(error.into());
        }
        Ok(())
    }

    async fn write_command(&mut self, tag: &str, command_args: &str) -> Result<()> {
        let mut line = String::with_capacity(tag.len() + command_args.len() + 3);
        line.push_str(tag);
        line.push(' ');
        line.push_str(command_args);
        line.push_str("\r\n");
        self.write_bytes(line.as_bytes()).await
    }

    async fn write_command_fragment(
        &mut self,
        tag: Option<&str>,
        bytes: &[u8],
        terminate: bool,
    ) -> Result<()> {
        let tag_len = tag.map_or(0, |tag| tag.len() + 1);
        let terminator_len = usize::from(terminate) * 2;
        let mut fragment = Vec::with_capacity(tag_len + bytes.len() + terminator_len);
        if let Some(tag) = tag {
            fragment.extend_from_slice(tag.as_bytes());
            fragment.push(b' ');
        }
        fragment.extend_from_slice(bytes);
        if terminate {
            fragment.extend_from_slice(b"\r\n");
        }
        self.write_bytes(&fragment).await
    }

    async fn write_done(&mut self) -> Result<()> {
        self.write_bytes(b"DONE\r\n").await
    }

    async fn write_response_line(&mut self, response: &str) -> Result<()> {
        let mut line = String::with_capacity(response.len() + 2);
        line.push_str(response);
        line.push_str("\r\n");
        self.write_bytes(line.as_bytes()).await
    }

    async fn write_literal_payload_from_reader<R>(
        &mut self,
        reader: &mut R,
        literal_len: usize,
    ) -> Result<()>
    where
        R: AsyncRead + Unpin + ?Sized,
    {
        let mut remaining = literal_len;
        let mut buffer = [0_u8; 8192];

        while remaining > 0 {
            let amount = remaining.min(buffer.len());
            let read = match reader.read(&mut buffer[..amount]).await {
                Ok(0) => {
                    self.poison_connection().await;
                    return Err(Error::InvalidInput(
                        "APPEND message reader ended before the advertised literal length".into(),
                    ));
                }
                Ok(read) => read,
                Err(error) => {
                    self.poison_connection().await;
                    return Err(error.into());
                }
            };

            if let Err(error) = self.stream.write_all(&buffer[..read]).await {
                self.poisoned = true;
                return Err(error.into());
            }
            remaining -= read;
        }

        Ok(())
    }

    async fn write_literal_from_reader<R>(
        &mut self,
        reader: &mut R,
        literal_len: usize,
    ) -> Result<()>
    where
        R: AsyncRead + Unpin + ?Sized,
    {
        self.write_literal_payload_from_reader(reader, literal_len)
            .await?;

        if let Err(error) = self.stream.write_all(b"\r\n").await {
            self.poisoned = true;
            return Err(error.into());
        }
        if let Err(error) = self.stream.flush().await {
            self.poisoned = true;
            return Err(error.into());
        }
        Ok(())
    }

    fn observe_untagged_mailbox_event(&mut self, response: &UntaggedResponse) {
        let Some(state) = &mut self.mailbox_state else {
            return;
        };
        match response {
            UntaggedResponse::Exists(count) => state.messages = Some(*count),
            UntaggedResponse::Recent(count) => state.recent = Some(*count),
            UntaggedResponse::Status {
                code: Some(code), ..
            } => apply_mailbox_response_code(state, code),
            _ => {}
        }
    }

    fn observe_result_events(&mut self, result: &CommandResult) {
        for response in &result.responses {
            self.observe_untagged_mailbox_event(response);
        }
        if let (Some(state), Some(code)) = (&mut self.mailbox_state, &result.code) {
            apply_mailbox_response_code(state, code);
        }
    }

    fn observe_rejected_append_events(
        &mut self,
        responses: &[UntaggedResponse],
        code: Option<&ResponseCode>,
    ) {
        for response in responses {
            self.observe_untagged_mailbox_event(response);
        }
        if let (Some(state), Some(code)) = (&mut self.mailbox_state, code) {
            apply_mailbox_response_code(state, code);
        }
    }

    fn observe_command_result(&mut self, command_args: &str, result: &CommandResult) {
        // CLOSED means QRESYNC implicitly closed the previously selected mailbox.
        if result
            .response_codes()
            .iter()
            .any(|code| matches!(code, ResponseCode::Closed))
        {
            self.mailbox_state = None;
        }

        let command = command_args
            .split_ascii_whitespace()
            .next()
            .unwrap_or_default()
            .to_ascii_uppercase();
        if matches!(command.as_str(), "SELECT" | "EXAMINE") {
            match result.status {
                Status::Ok => self.mailbox_state = Some(MailboxStatus::default()),
                // SELECT/EXAMINE deselect the previous mailbox before the
                // selection attempt. A NO failure therefore leaves no selected
                // mailbox. BAD means the command was not understood and does
                // not have that state effect.
                Status::No => self.mailbox_state = None,
                _ => {}
            }
        }

        self.observe_result_events(result);

        if result.status == Status::Ok
            && matches!(command.as_str(), "CLOSE" | "UNSELECT" | "LOGOUT")
        {
            self.mailbox_state = None;
        }
    }

    async fn poison_connection(&mut self) {
        self.poisoned = true;
        let _ = self.stream.shutdown().await;
    }

    async fn read_response(&mut self) -> Result<Response> {
        let raw = match read_logical_response_with_limit(
            &mut self.stream,
            self.limits.max_logical_response_bytes(),
        )
        .await
        {
            Ok(raw) => raw,
            Err(error) => {
                self.poisoned = true;
                return Err(error);
            }
        };
        match crate::parser::parse_response_with_limits(&raw, self.limits) {
            Ok(response) => Ok(response),
            Err(error) => {
                self.poisoned = true;
                Err(error)
            }
        }
    }

    async fn read_response_streaming_literals<H>(&mut self, handler: &mut H) -> Result<Response>
    where
        H: LiteralStreamHandler,
    {
        let raw = match read_logical_response_with_streaming_literals(
            &mut self.stream,
            self.limits.max_logical_response_bytes(),
            handler,
        )
        .await
        {
            Ok(raw) => raw,
            Err(error) => {
                self.poisoned = true;
                return Err(error);
            }
        };
        match crate::parser::parse_response_with_limits(&raw, self.limits) {
            Ok(response) => Ok(response),
            Err(error) => {
                self.poisoned = true;
                Err(error)
            }
        }
    }

    fn record_greeting_capabilities(&mut self, code: Option<ResponseCode>) {
        if let Some(ResponseCode::Capability(capabilities)) = code {
            self.capability_snapshot.replace_advertised(capabilities);
        }
    }

    fn record_capabilities_from_result(&mut self, result: &CommandResult) {
        if let Some(capabilities) = capabilities_from_result(result) {
            self.capability_snapshot.replace_advertised(capabilities);
        }
    }

    async fn consume_greeting(&mut self) -> Result<()> {
        match self.read_response().await? {
            Response::Untagged(UntaggedResponse::Status {
                status: Status::Ok,
                code,
                ..
            }) => {
                self.preauthenticated = false;
                self.record_greeting_capabilities(code);
                Ok(())
            }
            Response::Untagged(UntaggedResponse::Status {
                status: Status::Preauth,
                code,
                ..
            }) => {
                self.preauthenticated = true;
                self.record_greeting_capabilities(code);
                Ok(())
            }
            Response::Untagged(UntaggedResponse::Status {
                status: Status::Bye,
                text,
                ..
            }) => Err(Error::Protocol(format!(
                "server rejected the connection in its greeting: {text}"
            ))),
            _ => Err(Error::UnexpectedResponse(
                "expected an untagged OK or PREAUTH server greeting".into(),
            )),
        }
    }

    async fn finish_command_result(
        &mut self,
        expected_tag: &str,
        mut responses: Vec<UntaggedResponse>,
        allow_bye_completion: bool,
    ) -> Result<CommandResult> {
        loop {
            match self.read_response().await? {
                Response::Untagged(response) => {
                    let bye_text = untagged_bye_text(&response).map(str::to_owned);
                    if let Some(text) = bye_text
                        && !allow_bye_completion
                    {
                        self.poison_connection().await;
                        return Err(Error::Protocol(format!(
                            "server closed the connection with BYE while waiting for '{expected_tag}': {text}"
                        )));
                    }
                    responses.push(response);
                }
                Response::Continuation { .. } => {
                    self.poison_connection().await;
                    return Err(Error::UnexpectedResponse(
                        "server requested continuation data for a command that cannot supply it"
                            .into(),
                    ));
                }
                Response::Tagged {
                    tag,
                    status,
                    code,
                    text,
                } if tag == expected_tag => {
                    let result = CommandResult {
                        status,
                        code,
                        text,
                        responses,
                    };
                    self.observe_result_events(&result);
                    if result.status == Status::Ok {
                        self.record_capabilities_from_result(&result);
                    }
                    if result.server_closed() {
                        self.poison_connection().await;
                    }
                    return Ok(result);
                }
                Response::Tagged { tag, .. } => {
                    self.poison_connection().await;
                    return Err(Error::Protocol(format!(
                        "received tagged response for '{tag}' while waiting for '{expected_tag}'"
                    )));
                }
            }
        }
    }

    async fn discard_authentication_completion(&mut self, expected_tag: &str) -> Result<()> {
        loop {
            match self.read_response().await? {
                Response::Untagged(response) => {
                    if let Some(text) = untagged_bye_text(&response) {
                        self.poison_connection().await;
                        return Err(Error::Protocol(format!(
                            "server closed the connection with BYE while cancelling authentication: {text}"
                        )));
                    }
                }
                Response::Continuation { .. } => {
                    self.poison_connection().await;
                    return Err(Error::Protocol(
                        "server continued the SASL exchange after client cancellation".into(),
                    ));
                }
                Response::Tagged { tag, .. } if tag == expected_tag => return Ok(()),
                Response::Tagged { tag, .. } => {
                    self.poison_connection().await;
                    return Err(Error::Protocol(format!(
                        "received tagged response for '{tag}' while cancelling authentication tag '{expected_tag}'"
                    )));
                }
            }
        }
    }

    async fn collect_command_result(
        &mut self,
        expected_tag: &str,
        allow_bye_completion: bool,
    ) -> Result<CommandResult> {
        self.finish_command_result(expected_tag, Vec::new(), allow_bye_completion)
            .await
    }
}

impl Client {
    pub async fn connect_tls(host: &str, port: u16) -> Result<Self> {
        Self::connect_tls_with_config(host, port, ClientConfig::default()).await
    }

    /// Connect with implicit TLS using explicit connection configuration.
    ///
    /// TLS certificate validation remains strict regardless of configuration.
    /// The configured connect timeout covers TCP connection establishment,
    /// TLS negotiation, and the server greeting.
    pub async fn connect_tls_with_config(
        host: &str,
        port: u16,
        config: ClientConfig,
    ) -> Result<Self> {
        with_connect_timeout(
            config.connect_timeout,
            format!("TLS connection to {host}:{port}"),
            Self::connect_tls_inner(host, port, config),
        )
        .await
    }

    async fn connect_tls_inner(host: &str, port: u16, config: ClientConfig) -> Result<Self> {
        let connector = native_tls_connector()?;
        let server_name = tls_server_name(host)?;
        let tcp = TcpStream::connect((host, port)).await?;
        let tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|error| Error::Tls(error.to_string()))?;
        Self::from_stream_with_greeting_security_config(Box::new(tls), true, config).await
    }

    /// Connect using plaintext STARTTLS negotiation followed by strict TLS validation.
    ///
    /// The server must advertise STARTTLS in the greeting CAPABILITY response
    /// code or in a CAPABILITY exchange performed before the upgrade. PREAUTH
    /// greetings are rejected because STARTTLS is not meaningful in the
    /// authenticated state. Cached pre-TLS capabilities and queued plaintext
    /// untagged responses are discarded during the upgrade, and CAPABILITY is
    /// reissued on the TLS transport before this constructor returns.
    ///
    /// Buffering limitation: tokio-rustls cannot take ownership of the
    /// plaintext stream while preserving bytes already inside `BufStream`'s
    /// read buffer. Any plaintext bytes read beyond the tagged STARTTLS OK are
    /// therefore discarded rather than carried into the TLS stream or exposed
    /// as post-TLS data. A conforming server cannot have sent TLS handshake
    /// bytes at that point because the client has not yet sent its ClientHello,
    /// so this discard can only affect non-conforming plaintext injected after
    /// the STARTTLS response.
    pub async fn connect_starttls(host: &str, port: u16) -> Result<Self> {
        Self::connect_starttls_with_config(host, port, ClientConfig::default()).await
    }

    /// Connect using STARTTLS with explicit connection configuration.
    ///
    /// The configured connect timeout covers the complete constructor: plaintext
    /// greeting, any pre-upgrade CAPABILITY exchange, STARTTLS negotiation, TLS
    /// handshake, and post-upgrade CAPABILITY refresh. Command timeouts also
    /// apply independently to the commands used inside that sequence.
    pub async fn connect_starttls_with_config(
        host: &str,
        port: u16,
        config: ClientConfig,
    ) -> Result<Self> {
        with_connect_timeout(
            config.connect_timeout,
            format!("STARTTLS connection to {host}:{port}"),
            Self::connect_starttls_inner(host, port, config),
        )
        .await
    }

    async fn connect_starttls_inner(host: &str, port: u16, config: ClientConfig) -> Result<Self> {
        let tcp = TcpStream::connect((host, port)).await?;
        let mut client = Self::from_stream_with_config(Box::new(tcp), config);
        client.inner.consume_greeting().await?;

        if client.inner.preauthenticated {
            return Err(Error::Protocol(
                "STARTTLS cannot be used after a PREAUTH greeting".into(),
            ));
        }

        if client.inner.capability_snapshot.advertised().is_empty() {
            client.capability().await?;
        }
        if !client.inner.capability_snapshot.has_advertised("STARTTLS") {
            return Err(Error::Protocol(
                "server does not advertise the STARTTLS capability".into(),
            ));
        }

        client.execute_checked("STARTTLS", false).await?;
        client.inner.capability_snapshot.clear();

        let connector = native_tls_connector()?;
        let server_name = tls_server_name(host)?;
        let InnerClient {
            stream,
            tag_counter,
            ..
        } = client.inner;
        let stream = stream.into_inner();
        let tls = connector
            .connect(server_name, stream)
            .await
            .map_err(|error| Error::Tls(error.to_string()))?;

        let mut inner = InnerClient::new_tls(Box::new(tls));
        inner.tag_counter = tag_counter;
        inner.apply_config(config);
        let mut client = Self { inner };
        client.capability().await?;
        Ok(client)
    }

    /// Connect without TLS. This is intentionally explicit and should normally
    /// be used only for local test servers.
    pub async fn connect_plaintext(host: &str, port: u16) -> Result<Self> {
        Self::connect_plaintext_with_config(host, port, ClientConfig::default()).await
    }

    /// Connect without TLS using explicit connection configuration.
    ///
    /// This is intentionally explicit and should normally be used only for
    /// local test servers. The configured connect timeout covers TCP connection
    /// establishment and the server greeting.
    pub async fn connect_plaintext_with_config(
        host: &str,
        port: u16,
        config: ClientConfig,
    ) -> Result<Self> {
        with_connect_timeout(
            config.connect_timeout,
            format!("plaintext connection to {host}:{port}"),
            Self::connect_plaintext_inner(host, port, config),
        )
        .await
    }

    async fn connect_plaintext_inner(host: &str, port: u16, config: ClientConfig) -> Result<Self> {
        let tcp = TcpStream::connect((host, port)).await?;
        Self::from_stream_with_greeting_security_config(Box::new(tcp), false, config).await
    }

    #[doc(hidden)]
    pub fn from_stream(stream: BoxedStream) -> Self {
        Self::from_stream_with_config(stream, ClientConfig::default())
    }

    #[doc(hidden)]
    pub fn from_stream_with_config(stream: BoxedStream, config: ClientConfig) -> Self {
        let mut inner = InnerClient::new(stream);
        inner.apply_config(config);
        Self { inner }
    }

    #[doc(hidden)]
    pub async fn from_stream_with_greeting(stream: BoxedStream) -> Result<Self> {
        Self::from_stream_with_greeting_security_config(stream, false, ClientConfig::default())
            .await
    }

    async fn from_stream_with_greeting_security_config(
        stream: BoxedStream,
        tls: bool,
        config: ClientConfig,
    ) -> Result<Self> {
        let mut client = Self {
            inner: InnerClient::with_transport_security(stream, tls),
        };
        client.inner.apply_config(config);
        client.inner.consume_greeting().await?;
        Ok(client)
    }

    pub fn is_preauthenticated(&self) -> bool {
        self.inner.preauthenticated
    }

    /// The capability and revision state currently known by this client.
    pub fn capability_snapshot(&self) -> &CapabilitySnapshot {
        &self.inner.capability_snapshot
    }

    /// The IMAP protocol revision currently known to be active.
    pub fn imap_revision(&self) -> ImapRevision {
        self.inner.capability_snapshot.revision()
    }

    /// Whether a capability is advertised or explicitly enabled in the current snapshot.
    pub fn supports_capability(&self, capability: &str) -> bool {
        self.inner.capability_snapshot.supports(capability)
    }

    /// Memory-use limits currently applied while reading and processing responses.
    pub fn protocol_limits(&self) -> ProtocolLimits {
        self.inner.limits
    }

    /// Replace memory-use limits applied to subsequently read responses.
    ///
    /// Changing the limits does not affect data already read or events already
    /// queued by IDLE. Because response assembly is literal-aware, oversized
    /// literals are rejected before their payload is allocated or read beyond
    /// the configured logical-response budget. The ESEARCH expansion limit is
    /// applied only when vector-valued search compatibility APIs explicitly
    /// materialize compact `ALL` results; compact-preserving search APIs do
    /// not perform that allocation.
    pub fn set_protocol_limits(&mut self, limits: ProtocolLimits) {
        self.inner.limits = limits;
    }

    /// Maximum duration currently applied to command completion.
    pub fn command_timeout(&self) -> Option<Duration> {
        self.inner.command_timeout
    }

    /// Replace the timeout applied to subsequently started commands.
    ///
    /// A command timeout is a protocol-safety watchdog, not a retryable error:
    /// when it expires the connection is poisoned because partial wire input or
    /// output cannot be reconciled with the serialized command stream.
    pub fn set_command_timeout(&mut self, timeout: Option<Duration>) {
        self.inner.command_timeout = timeout;
    }

    /// Last observed state of the currently selected mailbox.
    ///
    /// This passive snapshot is updated from SELECT/EXAMINE responses and later
    /// command/IDLE events. HIGHESTMODSEQ is authoritative only when supplied by
    /// the server; per-message MODSEQ values are deliberately not used to infer
    /// a mailbox high-water mark, because doing so can skip synchronization of
    /// messages that were not reported. Sequence/UID cache reconciliation remains
    /// the caller's responsibility.
    pub fn selected_mailbox_state(&self) -> Option<&MailboxStatus> {
        self.inner.mailbox_state.as_ref()
    }

    /// Maximum response silence currently tolerated by `idle_next`.
    pub fn idle_timeout(&self) -> Option<Duration> {
        self.inner.idle_timeout
    }

    /// Replace the silence timeout used by subsequent `idle_next` calls.
    ///
    /// This is a heartbeat/silence timeout before the first byte of the next
    /// response. It does not stop or renew IDLE automatically.
    pub fn set_idle_timeout(&mut self, timeout: Option<Duration>) {
        self.inner.idle_timeout = timeout;
    }

    /// Number of already-observed events that belong to an IDLE session rather
    /// than to any later command.
    pub fn pending_event_count(&self) -> usize {
        self.inner.pending_untagged.len()
    }

    /// Take already-observed events that belong to an IDLE session.
    ///
    /// These events are never prepended to the metadata for whichever command
    /// happens to run next. This serialized client cannot detect server data
    /// while it is not reading, but events it has already read and queued
    /// internally (notably around IDLE startup and shutdown) remain here until
    /// the caller takes them.
    pub fn take_pending_events(&mut self) -> Vec<UntaggedResponse> {
        self.inner.pending_untagged.drain(..).collect()
    }

    pub async fn capability(&mut self) -> Result<Vec<String>> {
        Ok(self.capability_detailed().await?.value)
    }

    /// CAPABILITY paired with all untagged events observed during the command.
    pub async fn capability_detailed(&mut self) -> Result<OperationResult<Vec<String>>> {
        let result = self.execute_checked("CAPABILITY", false).await?;
        let capabilities = capabilities_from_result(&result).ok_or_else(|| {
            Error::UnexpectedResponse("CAPABILITY completed without a capability response".into())
        })?;
        Ok(OperationResult::new(capabilities, result))
    }

    pub async fn enable(&mut self, capabilities: &[&str]) -> Result<Vec<String>> {
        Ok(self.enable_detailed(capabilities).await?.value)
    }

    /// ENABLE paired with all untagged events observed during the command.
    pub async fn enable_detailed(
        &mut self,
        capabilities: &[&str],
    ) -> Result<OperationResult<Vec<String>>> {
        let args = crate::command::enable(capabilities)?;
        let result = self.execute_checked(&args, false).await?;
        let mut enabled = Vec::new();
        let mut saw_enabled = false;

        for response in &result.responses {
            if let UntaggedResponse::Enabled(capabilities) = response {
                saw_enabled = true;
                enabled.extend(capabilities.iter().cloned());
            }
        }

        if saw_enabled {
            self.inner.capability_snapshot.note_enabled(&enabled);
            Ok(OperationResult::new(enabled, result))
        } else {
            Err(Error::UnexpectedResponse(
                "ENABLE completed without an ENABLED response".into(),
            ))
        }
    }

    pub async fn enable_imap4rev2(&mut self) -> Result<bool> {
        Ok(self.enable_imap4rev2_detailed().await?.value)
    }

    /// ENABLE IMAP4rev2 paired with complete command metadata.
    pub async fn enable_imap4rev2_detailed(&mut self) -> Result<OperationResult<bool>> {
        let operation = self.enable_detailed(&["IMAP4rev2"]).await?;
        Ok(operation.map(|enabled| {
            enabled
                .iter()
                .any(|capability| capability.eq_ignore_ascii_case("IMAP4rev2"))
        }))
    }

    /// Exchange implementation identification using the RFC 2971 ID extension.
    ///
    /// The returned value is `None` when the command completes without the
    /// optional untagged ID response. `Some(IdParameters::Nil)` is distinct:
    /// the server explicitly sent `* ID NIL`. The client does not alter its
    /// behavior based on identification data, as required by RFC 2971.
    pub async fn id(&mut self, parameters: &IdParameters) -> Result<Option<IdParameters>> {
        Ok(self.id_detailed(parameters).await?.value)
    }

    /// ID paired with complete command metadata.
    ///
    /// Client parameters are validated for RFC 2971 field/value lengths, the
    /// 30-pair limit, CHAR8's NUL exclusion, and case-insensitive duplicate
    /// field names. Strings outside the printable-ASCII quoted repertoire are
    /// sent as synchronizing literals, preserving both IMAP4rev1
    /// interoperability and IMAP4rev2 correctness without requiring LITERAL+.
    pub async fn id_detailed(
        &mut self,
        parameters: &IdParameters,
    ) -> Result<OperationResult<Option<IdParameters>>> {
        let serialized = crate::command::id_serialized(parameters)?;
        let result = self.execute_serialized_checked(&serialized, "ID").await?;
        let server_parameters = result.responses.iter().find_map(|response| match response {
            UntaggedResponse::Id(parameters) => Some(parameters.clone()),
            _ => None,
        });
        Ok(OperationResult::new(server_parameters, result))
    }

    pub async fn login(&mut self, username: &str, password: &str) -> Result<()> {
        self.login_detailed(username, password).await?;
        Ok(())
    }

    /// LOGIN paired with complete command metadata.
    pub async fn login_detailed(
        &mut self,
        username: &str,
        password: &str,
    ) -> Result<OperationResult<()>> {
        if self.inner.preauthenticated {
            return Err(Error::Protocol(
                "LOGIN is not valid after a PREAUTH greeting".into(),
            ));
        }
        let args = crate::command::login(username, password)?;
        let result = self.execute_checked(&args, true).await?;
        Ok(OperationResult::new((), result))
    }

    pub async fn authenticate_plain(
        &mut self,
        authzid: Option<&str>,
        authcid: &str,
        password: &str,
    ) -> Result<()> {
        self.authenticate_plain_detailed(authzid, authcid, password)
            .await?;
        Ok(())
    }

    /// AUTHENTICATE PLAIN paired with complete command metadata.
    pub async fn authenticate_plain_detailed(
        &mut self,
        authzid: Option<&str>,
        authcid: &str,
        password: &str,
    ) -> Result<OperationResult<()>> {
        let initial = crate::auth::plain_sasl_initial_response(authzid, authcid, password)?;
        self.authenticate_sasl("PLAIN", initial).await
    }

    pub async fn authenticate_oauthbearer(&mut self, user: &str, access_token: &str) -> Result<()> {
        self.authenticate_oauthbearer_detailed(user, access_token)
            .await?;
        Ok(())
    }

    /// AUTHENTICATE OAUTHBEARER paired with complete command metadata.
    pub async fn authenticate_oauthbearer_detailed(
        &mut self,
        user: &str,
        access_token: &str,
    ) -> Result<OperationResult<()>> {
        let initial = crate::auth::oauthbearer_initial_response(user, access_token)?;
        self.authenticate_sasl("OAUTHBEARER", initial).await
    }

    pub async fn authenticate_xoauth2(&mut self, user: &str, access_token: &str) -> Result<()> {
        self.authenticate_xoauth2_detailed(user, access_token)
            .await?;
        Ok(())
    }

    /// AUTHENTICATE XOAUTH2 paired with complete command metadata.
    pub async fn authenticate_xoauth2_detailed(
        &mut self,
        user: &str,
        access_token: &str,
    ) -> Result<OperationResult<()>> {
        let initial = crate::auth::xoauth2_initial_response(user, access_token)?;
        self.authenticate_sasl("XOAUTH2", initial).await
    }

    pub async fn select(&mut self, mailbox: &str) -> Result<MailboxStatus> {
        Ok(self.select_detailed(mailbox).await?.value)
    }

    /// SELECT paired with complete command metadata.
    pub async fn select_detailed(
        &mut self,
        mailbox: &str,
    ) -> Result<OperationResult<MailboxStatus>> {
        let args = crate::command::select(mailbox)?;
        let result = self.execute_checked(&args, false).await?;
        let status = mailbox_status_from_result(&result);
        Ok(OperationResult::new(status, result))
    }

    pub async fn examine(&mut self, mailbox: &str) -> Result<MailboxStatus> {
        Ok(self.examine_detailed(mailbox).await?.value)
    }

    /// EXAMINE paired with complete command metadata.
    pub async fn examine_detailed(
        &mut self,
        mailbox: &str,
    ) -> Result<OperationResult<MailboxStatus>> {
        let args = crate::command::examine(mailbox)?;
        let result = self.execute_checked(&args, false).await?;
        let status = mailbox_status_from_result(&result);
        Ok(OperationResult::new(status, result))
    }

    /// SELECT with the CONDSTORE enabling parameter.
    pub async fn select_condstore(&mut self, mailbox: &str) -> Result<MailboxStatus> {
        Ok(self.select_condstore_detailed(mailbox).await?.value)
    }

    /// SELECT (CONDSTORE) paired with complete command metadata.
    pub async fn select_condstore_detailed(
        &mut self,
        mailbox: &str,
    ) -> Result<OperationResult<MailboxStatus>> {
        let args = crate::command::select_condstore(mailbox)?;
        let result = self.execute_checked(&args, false).await?;
        let status = mailbox_status_from_result(&result);
        Ok(OperationResult::new(status, result))
    }

    /// EXAMINE with the CONDSTORE enabling parameter.
    pub async fn examine_condstore(&mut self, mailbox: &str) -> Result<MailboxStatus> {
        Ok(self.examine_condstore_detailed(mailbox).await?.value)
    }

    /// EXAMINE (CONDSTORE) paired with complete command metadata.
    pub async fn examine_condstore_detailed(
        &mut self,
        mailbox: &str,
    ) -> Result<OperationResult<MailboxStatus>> {
        let args = crate::command::examine_condstore(mailbox)?;
        let result = self.execute_checked(&args, false).await?;
        let status = mailbox_status_from_result(&result);
        Ok(OperationResult::new(status, result))
    }

    /// SELECT with QRESYNC resynchronization parameters.
    ///
    /// QRESYNC must have been enabled successfully before using this method;
    /// otherwise servers are required to reject the parameter.
    pub async fn select_qresync(
        &mut self,
        mailbox: &str,
        selection: &QResyncSelection,
    ) -> Result<MailboxStatus> {
        Ok(self
            .select_qresync_detailed(mailbox, selection)
            .await?
            .value)
    }

    /// SELECT (QRESYNC ...) paired with complete command metadata.
    pub async fn select_qresync_detailed(
        &mut self,
        mailbox: &str,
        selection: &QResyncSelection,
    ) -> Result<OperationResult<MailboxStatus>> {
        let args = crate::command::select_qresync(mailbox, selection)?;
        let result = self.execute_checked(&args, false).await?;
        let status = mailbox_status_from_result(&result);
        Ok(OperationResult::new(status, result))
    }

    /// EXAMINE with QRESYNC resynchronization parameters.
    pub async fn examine_qresync(
        &mut self,
        mailbox: &str,
        selection: &QResyncSelection,
    ) -> Result<MailboxStatus> {
        Ok(self
            .examine_qresync_detailed(mailbox, selection)
            .await?
            .value)
    }

    /// EXAMINE (QRESYNC ...) paired with complete command metadata.
    pub async fn examine_qresync_detailed(
        &mut self,
        mailbox: &str,
        selection: &QResyncSelection,
    ) -> Result<OperationResult<MailboxStatus>> {
        let args = crate::command::examine_qresync(mailbox, selection)?;
        let result = self.execute_checked(&args, false).await?;
        let status = mailbox_status_from_result(&result);
        Ok(OperationResult::new(status, result))
    }

    pub async fn create(&mut self, mailbox: &str) -> Result<()> {
        self.create_detailed(mailbox).await?;
        Ok(())
    }

    /// CREATE paired with complete command metadata.
    pub async fn create_detailed(&mut self, mailbox: &str) -> Result<OperationResult<()>> {
        self.execute_unit_detailed(&crate::command::create(mailbox)?)
            .await
    }

    pub async fn delete(&mut self, mailbox: &str) -> Result<()> {
        self.delete_detailed(mailbox).await?;
        Ok(())
    }

    /// DELETE paired with complete command metadata.
    pub async fn delete_detailed(&mut self, mailbox: &str) -> Result<OperationResult<()>> {
        self.execute_unit_detailed(&crate::command::delete(mailbox)?)
            .await
    }

    pub async fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        self.rename_detailed(from, to).await?;
        Ok(())
    }

    /// RENAME paired with complete command metadata.
    pub async fn rename_detailed(&mut self, from: &str, to: &str) -> Result<OperationResult<()>> {
        self.execute_unit_detailed(&crate::command::rename(from, to)?)
            .await
    }

    pub async fn subscribe(&mut self, mailbox: &str) -> Result<()> {
        self.subscribe_detailed(mailbox).await?;
        Ok(())
    }

    /// SUBSCRIBE paired with complete command metadata.
    pub async fn subscribe_detailed(&mut self, mailbox: &str) -> Result<OperationResult<()>> {
        self.execute_unit_detailed(&crate::command::subscribe(mailbox)?)
            .await
    }

    pub async fn unsubscribe(&mut self, mailbox: &str) -> Result<()> {
        self.unsubscribe_detailed(mailbox).await?;
        Ok(())
    }

    /// UNSUBSCRIBE paired with complete command metadata.
    pub async fn unsubscribe_detailed(&mut self, mailbox: &str) -> Result<OperationResult<()>> {
        self.execute_unit_detailed(&crate::command::unsubscribe(mailbox)?)
            .await
    }

    pub async fn list(&mut self, reference: &str, pattern: &str) -> Result<Vec<MailboxInfo>> {
        Ok(self.list_detailed(reference, pattern).await?.value)
    }

    /// LIST paired with all untagged events observed during the command.
    pub async fn list_detailed(
        &mut self,
        reference: &str,
        pattern: &str,
    ) -> Result<OperationResult<Vec<MailboxInfo>>> {
        let args = crate::command::list(reference, pattern)?;
        let result = self.execute_checked(&args, false).await?;
        let mailboxes = result
            .responses
            .iter()
            .filter_map(|response| match response {
                UntaggedResponse::List(info) => Some(info.clone()),
                _ => None,
            })
            .collect();
        Ok(OperationResult::new(mailboxes, result))
    }

    /// Extended LIST using typed selection and return options.
    ///
    /// The selection-option list is always serialized, even when empty, so the
    /// command cannot degrade into the basic empty-pattern hierarchy probe.
    /// Multiple mailbox patterns use the RFC 5258 form; RFC 9051 servers only
    /// support that form when they also advertise LIST-EXTENDED.
    pub async fn list_extended(
        &mut self,
        selection_options: &[ListSelectOption],
        reference: &str,
        patterns: &[&str],
        return_options: &[ListReturnOption],
    ) -> Result<Vec<MailboxInfo>> {
        Ok(self
            .list_extended_detailed(selection_options, reference, patterns, return_options)
            .await?
            .value)
    }

    /// Extended LIST paired with all untagged events observed during the command.
    ///
    /// STATUS responses requested through `ListReturnOption::Status` remain in
    /// the detailed metadata in wire order. As with basic LIST, the primary
    /// value contains only typed LIST responses.
    pub async fn list_extended_detailed(
        &mut self,
        selection_options: &[ListSelectOption],
        reference: &str,
        patterns: &[&str],
        return_options: &[ListReturnOption],
    ) -> Result<OperationResult<Vec<MailboxInfo>>> {
        let args =
            crate::command::list_extended(selection_options, reference, patterns, return_options)?;
        let result = self.execute_checked(&args, false).await?;
        let mailboxes = result
            .responses
            .iter()
            .filter_map(|response| match response {
                UntaggedResponse::List(info) => Some(info.clone()),
                _ => None,
            })
            .collect();
        Ok(OperationResult::new(mailboxes, result))
    }

    /// LSUB paired with all untagged events observed during the command.
    ///
    /// LSUB is an IMAP4rev1 compatibility command and is obsolete in modern
    /// IMAP. Prefer LIST with subscription-related extended selection options
    /// when the server supports them.
    pub async fn lsub(&mut self, reference: &str, pattern: &str) -> Result<Vec<MailboxInfo>> {
        Ok(self.lsub_detailed(reference, pattern).await?.value)
    }

    /// LSUB paired with complete command metadata.
    pub async fn lsub_detailed(
        &mut self,
        reference: &str,
        pattern: &str,
    ) -> Result<OperationResult<Vec<MailboxInfo>>> {
        let args = crate::command::lsub(reference, pattern)?;
        let result = self.execute_checked(&args, false).await?;
        let mailboxes = result
            .responses
            .iter()
            .filter_map(|response| match response {
                UntaggedResponse::Lsub(info) => Some(info.clone()),
                _ => None,
            })
            .collect();
        Ok(OperationResult::new(mailboxes, result))
    }

    /// Fetch typed personal, other-users', and shared namespace descriptions.
    pub async fn namespace(&mut self) -> Result<NamespaceResponse> {
        Ok(self.namespace_detailed().await?.value)
    }

    /// NAMESPACE paired with complete command metadata.
    pub async fn namespace_detailed(&mut self) -> Result<OperationResult<NamespaceResponse>> {
        let args = crate::command::namespace();
        let result = self.execute_checked(&args, false).await?;
        let namespace = result
            .responses
            .iter()
            .find_map(|response| match response {
                UntaggedResponse::Namespace(value) => Some(value.clone()),
                _ => None,
            })
            .ok_or_else(|| {
                Error::UnexpectedResponse("NAMESPACE completed without a namespace response".into())
            })?;
        Ok(OperationResult::new(namespace, result))
    }

    pub async fn status(&mut self, mailbox: &str, items: &[StatusItem]) -> Result<MailboxStatus> {
        Ok(self.status_detailed(mailbox, items).await?.value)
    }

    /// STATUS paired with complete command metadata.
    pub async fn status_detailed(
        &mut self,
        mailbox: &str,
        items: &[StatusItem],
    ) -> Result<OperationResult<MailboxStatus>> {
        let args = crate::command::status(mailbox, items)?;
        let result = self.execute_checked(&args, false).await?;
        let mut status = MailboxStatus::default();
        let mut saw_status = false;

        for response in &result.responses {
            if let UntaggedResponse::MailboxStatus(item_status) = response {
                merge_mailbox_status(&mut status, item_status);
                saw_status = true;
            }
        }

        if saw_status {
            Ok(OperationResult::new(status, result))
        } else {
            Err(Error::UnexpectedResponse(
                "STATUS completed without a mailbox status response".into(),
            ))
        }
    }

    /// Fetch usage and limits for one quota root.
    ///
    /// QUOTA is an extension command. Check `QUOTA` and the applicable
    /// `QUOTA=RES-*` capabilities before relying on particular resources.
    pub async fn get_quota(&mut self, root: &str) -> Result<Quota> {
        Ok(self.get_quota_detailed(root).await?.value)
    }

    /// GETQUOTA paired with complete command metadata.
    pub async fn get_quota_detailed(&mut self, root: &str) -> Result<OperationResult<Quota>> {
        let args = crate::command::get_quota(root)?;
        let result = self.execute_checked(&args, false).await?;
        let quota = result
            .responses
            .iter()
            .find_map(|response| match response {
                UntaggedResponse::Quota(quota) => Some(quota.clone()),
                _ => None,
            })
            .ok_or_else(|| {
                Error::UnexpectedResponse("GETQUOTA completed without a QUOTA response".into())
            })?;
        Ok(OperationResult::new(quota, result))
    }

    /// Fetch the quota roots applying to a mailbox and their reported quotas.
    ///
    /// The returned [`MailboxQuotas`] preserves an empty root list. Quota root
    /// names are opaque astrings and need not name existing mailboxes.
    pub async fn get_quota_root(&mut self, mailbox: &str) -> Result<MailboxQuotas> {
        Ok(self.get_quota_root_detailed(mailbox).await?.value)
    }

    /// GETQUOTAROOT paired with complete command metadata.
    ///
    /// The primary value contains the typed QUOTAROOT response and every QUOTA
    /// response observed in wire order. The metadata remains necessary when the
    /// caller needs unsolicited events interleaved with those responses.
    pub async fn get_quota_root_detailed(
        &mut self,
        mailbox: &str,
    ) -> Result<OperationResult<MailboxQuotas>> {
        let args = crate::command::get_quota_root(mailbox)?;
        let result = self.execute_checked(&args, false).await?;
        let quota_root = result
            .responses
            .iter()
            .find_map(|response| match response {
                UntaggedResponse::QuotaRoot(quota_root) => Some(quota_root.clone()),
                _ => None,
            })
            .ok_or_else(|| {
                Error::UnexpectedResponse(
                    "GETQUOTAROOT completed without a QUOTAROOT response".into(),
                )
            })?;
        let value = MailboxQuotas {
            mailbox: quota_root.mailbox,
            roots: quota_root.roots,
            quotas: quota_responses_from_result(&result),
        };
        Ok(OperationResult::new(value, result))
    }

    /// Replace all resource limits on a quota root and return the server's QUOTA responses.
    ///
    /// SETQUOTA is a complete replacement operation: limits omitted from
    /// `limits` are discarded when the command succeeds. An empty slice is
    /// valid and requests removal of every limit on the root. Servers may round
    /// implementation-specific values, may expose system-imposed limits that
    /// cannot be changed, and may create or reattach quota roots in
    /// implementation-defined ways. Consequently, an OK result does not prove
    /// that the exact requested integers were installed; inspect the returned
    /// responses or issue GETQUOTA when that distinction matters.
    ///
    /// RFC 9208 does not define per-resource partial-success or atomicity
    /// semantics. A tagged NO can legally be accompanied by an untagged QUOTA
    /// response describing the unchanged or current state. As with other
    /// high-level APIs, command failure is reported as an error and does not
    /// carry response metadata; use the low-level `execute` escape hatch if a
    /// deployment requires inspecting failure-time QUOTA output. SETQUOTA
    /// requires the QUOTASET capability and normally administrative rights.
    pub async fn set_quota(&mut self, root: &str, limits: &[QuotaLimit]) -> Result<Vec<Quota>> {
        Ok(self.set_quota_detailed(root, limits).await?.value)
    }

    /// SETQUOTA paired with complete command metadata.
    ///
    /// The primary value contains all QUOTA responses in wire order. It is
    /// empty when the server returns no QUOTA response; such responses are
    /// optional for SETQUOTA.
    pub async fn set_quota_detailed(
        &mut self,
        root: &str,
        limits: &[QuotaLimit],
    ) -> Result<OperationResult<Vec<Quota>>> {
        let args = crate::command::set_quota(root, limits)?;
        let result = self.execute_checked(&args, false).await?;
        let quotas = quota_responses_from_result(&result);
        Ok(OperationResult::new(quotas, result))
    }

    /// Request an IMAP4rev1 checkpoint of the selected mailbox.
    ///
    /// CHECK was removed from the core IMAP4rev2 command set. This compatibility
    /// API intentionally does not synthesize replacement behavior; callers that
    /// require interoperability should consult capability/revision state first.
    pub async fn check(&mut self) -> Result<()> {
        self.check_detailed().await?;
        Ok(())
    }

    /// CHECK paired with complete command metadata.
    pub async fn check_detailed(&mut self) -> Result<OperationResult<()>> {
        self.execute_unit_detailed(&crate::command::check()).await
    }

    pub async fn close(&mut self) -> Result<()> {
        self.close_detailed().await?;
        Ok(())
    }

    /// CLOSE paired with complete command metadata.
    pub async fn close_detailed(&mut self) -> Result<OperationResult<()>> {
        self.execute_unit_detailed(&crate::command::close()).await
    }

    pub async fn unselect(&mut self) -> Result<()> {
        self.unselect_detailed().await?;
        Ok(())
    }

    /// UNSELECT paired with complete command metadata.
    pub async fn unselect_detailed(&mut self) -> Result<OperationResult<()>> {
        self.execute_unit_detailed(&crate::command::unselect())
            .await
    }

    /// Expunge messages and return the reported message sequence numbers.
    ///
    /// EXPUNGE response values are always message sequence numbers, never UIDs.
    /// Sequence numbers decrease as earlier messages are expunged, so callers
    /// that need the complete renumbering context should use
    /// [`Client::expunge_detailed`] and inspect every event in order.
    pub async fn expunge(&mut self) -> Result<Vec<u32>> {
        Ok(self.expunge_detailed().await?.value)
    }

    /// EXPUNGE paired with complete command metadata.
    ///
    /// Both the returned value and
    /// [`CommandResult::expunge_sequence_numbers`] contain message sequence
    /// numbers, never UIDs.
    pub async fn expunge_detailed(&mut self) -> Result<OperationResult<Vec<u32>>> {
        let args = crate::command::expunge();
        let result = self.execute_checked(&args, false).await?;
        let expunged = result.expunge_sequence_numbers();
        Ok(OperationResult::new(expunged, result))
    }

    /// Expunge messages selected by UID and return reported message sequence numbers.
    ///
    /// Although `sequence` is a UID set, EXPUNGE response values are still
    /// message sequence numbers, never UIDs. Use [`Client::uid_expunge_detailed`]
    /// when renumbering-sensitive unsolicited events must be preserved.
    pub async fn uid_expunge(&mut self, sequence: &SequenceSet) -> Result<Vec<u32>> {
        Ok(self.uid_expunge_detailed(sequence).await?.value)
    }

    /// UID EXPUNGE paired with complete command metadata.
    ///
    /// The command input is a UID set, but every EXPUNGE value in the result
    /// and metadata is a message sequence number, never a UID.
    pub async fn uid_expunge_detailed(
        &mut self,
        sequence: &SequenceSet,
    ) -> Result<OperationResult<Vec<u32>>> {
        let args = crate::command::uid_expunge(sequence)?;
        let result = self.execute_checked(&args, false).await?;
        let expunged = result.expunge_sequence_numbers();
        Ok(OperationResult::new(expunged, result))
    }

    /// Search for message sequence numbers as a vector.
    ///
    /// This compatibility convenience expands numeric ESEARCH `ALL` data using
    /// the configured expansion limit. It cannot represent wildcard `*` endpoints
    /// and cannot distinguish an omitted ESEARCH `ALL` value from an empty
    /// result. Use [`Client::search_response`] when exact compact results or
    /// complete ESEARCH return data matter.
    pub async fn search(&mut self, criteria: &str) -> Result<Vec<u32>> {
        Ok(self.search_detailed(criteria).await?.value)
    }

    /// Vector-valued SEARCH paired with complete command metadata.
    ///
    /// See [`Client::search`] for the compatibility conversion and its
    /// wildcard/expansion limitations.
    pub async fn search_detailed(&mut self, criteria: &str) -> Result<OperationResult<Vec<u32>>> {
        let args = crate::command::search(criteria)?;
        let result = self.execute_checked(&args, false).await?;
        let numbers = search_numbers_from_result(
            &result,
            false,
            self.inner.limits.max_expanded_sequence_results(),
        )?;
        Ok(OperationResult::new(numbers, result))
    }

    /// Search for message sequence numbers without expanding compact results.
    ///
    /// The returned [`SearchResponse`] preserves either the legacy SEARCH
    /// vector or the complete ESEARCH response. ESEARCH `ALL` remains a compact
    /// [`SequenceSet`], including any wildcard `*` endpoint. `None` means that
    /// the server did not return search data for the command.
    pub async fn search_response(&mut self, criteria: &str) -> Result<Option<SearchResponse>> {
        Ok(self.search_response_detailed(criteria).await?.value)
    }

    /// Compact-preserving SEARCH paired with complete command metadata.
    pub async fn search_response_detailed(
        &mut self,
        criteria: &str,
    ) -> Result<OperationResult<Option<SearchResponse>>> {
        let args = crate::command::search(criteria)?;
        let result = self.execute_checked(&args, false).await?;
        let response = search_response_from_result(&result, false)?;
        Ok(OperationResult::new(response, result))
    }

    /// Search for UIDs as a vector.
    ///
    /// This compatibility convenience expands numeric ESEARCH `ALL` data using
    /// the configured expansion limit. It cannot represent wildcard `*` endpoints
    /// and cannot distinguish an omitted ESEARCH `ALL` value from an empty
    /// result. Use [`Client::uid_search_response`] when exact compact results or
    /// complete ESEARCH return data matter.
    pub async fn uid_search(&mut self, criteria: &str) -> Result<Vec<u32>> {
        Ok(self.uid_search_detailed(criteria).await?.value)
    }

    /// Vector-valued UID SEARCH paired with complete command metadata.
    ///
    /// See [`Client::uid_search`] for the compatibility conversion and its
    /// wildcard/expansion limitations.
    pub async fn uid_search_detailed(
        &mut self,
        criteria: &str,
    ) -> Result<OperationResult<Vec<u32>>> {
        let args = crate::command::uid_search(criteria)?;
        let result = self.execute_checked(&args, false).await?;
        let numbers = search_numbers_from_result(
            &result,
            true,
            self.inner.limits.max_expanded_sequence_results(),
        )?;
        Ok(OperationResult::new(numbers, result))
    }

    /// Search for UIDs without expanding compact results.
    ///
    /// The returned [`SearchResponse`] preserves either the legacy SEARCH
    /// vector or the complete ESEARCH response. ESEARCH `ALL` remains a compact
    /// [`SequenceSet`], including any wildcard `*` endpoint. `None` means that
    /// the server did not return search data for the command.
    pub async fn uid_search_response(&mut self, criteria: &str) -> Result<Option<SearchResponse>> {
        Ok(self.uid_search_response_detailed(criteria).await?.value)
    }

    /// Compact-preserving UID SEARCH paired with complete command metadata.
    pub async fn uid_search_response_detailed(
        &mut self,
        criteria: &str,
    ) -> Result<OperationResult<Option<SearchResponse>>> {
        let args = crate::command::uid_search(criteria)?;
        let result = self.execute_checked(&args, false).await?;
        let response = search_response_from_result(&result, true)?;
        Ok(OperationResult::new(response, result))
    }

    /// Sort matching messages with the RFC 5256 SORT command.
    ///
    /// `SortResult.numbers` returned by this method are message sequence
    /// numbers, never UIDs. Search criteria keep their normal SEARCH meaning:
    /// bare sequence-set keys contain message sequence numbers, while the UID
    /// search key must be used when matching by UID. When CONDSTORE's MODSEQ
    /// criterion is used, `SortResult.modseq` preserves the response suffix.
    pub async fn sort(
        &mut self,
        criteria: &[SortCriterion],
        charset: &Charset,
        search_criteria: &str,
    ) -> Result<SortResult> {
        Ok(self
            .sort_detailed(criteria, charset, search_criteria)
            .await?
            .value)
    }

    /// SORT paired with all untagged events observed during the command.
    ///
    /// See [`Client::sort`] for the sequence-number semantics of the returned
    /// result.
    pub async fn sort_detailed(
        &mut self,
        criteria: &[SortCriterion],
        charset: &Charset,
        search_criteria: &str,
    ) -> Result<OperationResult<SortResult>> {
        let args = crate::command::sort(criteria, charset, search_criteria)?;
        let result = self.execute_checked(&args, false).await?;
        let sorted = sort_result_from_result(&result)?;
        Ok(OperationResult::new(sorted, result))
    }

    /// Sort matching messages with the RFC 5256 UID SORT command.
    ///
    /// `SortResult.numbers` returned by this method are UIDs. This changes only
    /// the meaning of the response numbers: search criteria are interpreted as
    /// they are for SORT and UID SEARCH, so bare sequence-set keys still contain
    /// message sequence numbers and the UID search key is required to match UIDs.
    pub async fn uid_sort(
        &mut self,
        criteria: &[SortCriterion],
        charset: &Charset,
        search_criteria: &str,
    ) -> Result<SortResult> {
        Ok(self
            .uid_sort_detailed(criteria, charset, search_criteria)
            .await?
            .value)
    }

    /// UID SORT paired with all untagged events observed during the command.
    ///
    /// See [`Client::uid_sort`] for the UID semantics of the returned result.
    pub async fn uid_sort_detailed(
        &mut self,
        criteria: &[SortCriterion],
        charset: &Charset,
        search_criteria: &str,
    ) -> Result<OperationResult<SortResult>> {
        let args = crate::command::uid_sort(criteria, charset, search_criteria)?;
        let result = self.execute_checked(&args, false).await?;
        let sorted = sort_result_from_result(&result)?;
        Ok(OperationResult::new(sorted, result))
    }

    /// Thread matching messages with the RFC 5256 THREAD command.
    ///
    /// Numbers in the returned [`ThreadBranch`] values are message sequence
    /// numbers, never UIDs. Search criteria keep their normal SEARCH meaning:
    /// bare sequence-set keys contain message sequence numbers, while the UID
    /// search key must be used when matching by UID.
    pub async fn thread(
        &mut self,
        algorithm: &ThreadAlgorithm,
        charset: &Charset,
        search_criteria: &str,
    ) -> Result<Vec<ThreadBranch>> {
        Ok(self
            .thread_detailed(algorithm, charset, search_criteria)
            .await?
            .value)
    }

    /// THREAD paired with all untagged events observed during the command.
    ///
    /// See [`Client::thread`] for the sequence-number semantics of the returned
    /// branches.
    pub async fn thread_detailed(
        &mut self,
        algorithm: &ThreadAlgorithm,
        charset: &Charset,
        search_criteria: &str,
    ) -> Result<OperationResult<Vec<ThreadBranch>>> {
        let args = crate::command::thread(algorithm, charset, search_criteria)?;
        let result = self.execute_checked(&args, false).await?;
        let threads = thread_branches_from_result(&result)?;
        Ok(OperationResult::new(threads, result))
    }

    /// Thread matching messages with the RFC 5256 UID THREAD command.
    ///
    /// Numbers in the returned [`ThreadBranch`] values are UIDs. This changes
    /// only the meaning of the response numbers: search criteria are interpreted
    /// as they are for THREAD and UID SEARCH, so bare sequence-set keys still
    /// contain message sequence numbers and the UID search key is required to
    /// match UIDs.
    pub async fn uid_thread(
        &mut self,
        algorithm: &ThreadAlgorithm,
        charset: &Charset,
        search_criteria: &str,
    ) -> Result<Vec<ThreadBranch>> {
        Ok(self
            .uid_thread_detailed(algorithm, charset, search_criteria)
            .await?
            .value)
    }

    /// UID THREAD paired with all untagged events observed during the command.
    ///
    /// See [`Client::uid_thread`] for the UID semantics of the returned branches.
    pub async fn uid_thread_detailed(
        &mut self,
        algorithm: &ThreadAlgorithm,
        charset: &Charset,
        search_criteria: &str,
    ) -> Result<OperationResult<Vec<ThreadBranch>>> {
        let args = crate::command::uid_thread(algorithm, charset, search_criteria)?;
        let result = self.execute_checked(&args, false).await?;
        let threads = thread_branches_from_result(&result)?;
        Ok(OperationResult::new(threads, result))
    }

    pub async fn fetch(
        &mut self,
        sequence: &SequenceSet,
        items: &str,
    ) -> Result<Vec<FetchResponse>> {
        Ok(self.fetch_detailed(sequence, items).await?.value)
    }

    /// FETCH paired with all untagged events observed during the command.
    pub async fn fetch_detailed(
        &mut self,
        sequence: &SequenceSet,
        items: &str,
    ) -> Result<OperationResult<Vec<FetchResponse>>> {
        let args = crate::command::fetch(sequence, items)?;
        let result = self.execute_checked(&args, false).await?;
        let fetched = fetch_responses_from_result(&result);
        Ok(OperationResult::new(fetched, result))
    }

    /// FETCH with body literals delivered incrementally instead of retained in memory.
    ///
    /// Recognized `BODY[...]`, `BINARY[...]`, `RFC822`, `RFC822.HEADER`, and
    /// `RFC822.TEXT` literal payloads are passed to `on_chunk` in wire order.
    /// In the returned parsed responses those streamed literals appear as empty
    /// byte strings; this is a deliberate representation trade-off that allows
    /// the parser to validate the remaining structure without retaining large
    /// payloads. Other literals (for example strings inside ENVELOPE or
    /// unrelated unsolicited responses) remain buffered and are still bounded
    /// by the configured logical-response memory limit.
    ///
    /// The callback is synchronous and does not require an additional stream
    /// dependency. It must not perform blocking work that would starve the async runtime;
    /// callers needing async sinks can forward chunks through a channel.
    /// FETCH with the CONDSTORE CHANGEDSINCE modifier.
    pub async fn fetch_changedsince(
        &mut self,
        sequence: &SequenceSet,
        items: &str,
        modseq: u64,
    ) -> Result<Vec<FetchResponse>> {
        Ok(self
            .fetch_changedsince_detailed(sequence, items, modseq)
            .await?
            .value)
    }

    /// CHANGEDSINCE FETCH paired with complete command metadata.
    pub async fn fetch_changedsince_detailed(
        &mut self,
        sequence: &SequenceSet,
        items: &str,
        modseq: u64,
    ) -> Result<OperationResult<Vec<FetchResponse>>> {
        let args = crate::command::fetch_changedsince(sequence, items, modseq)?;
        let result = self.execute_checked(&args, false).await?;
        let fetched = fetch_responses_from_result(&result);
        Ok(OperationResult::new(fetched, result))
    }

    /// UID FETCH with CHANGEDSINCE and optional VANISHED QRESYNC modifier.
    pub async fn uid_fetch_changedsince(
        &mut self,
        sequence: &SequenceSet,
        items: &str,
        modseq: u64,
        vanished: bool,
    ) -> Result<Vec<FetchResponse>> {
        Ok(self
            .uid_fetch_changedsince_detailed(sequence, items, modseq, vanished)
            .await?
            .value)
    }

    /// UID CHANGEDSINCE FETCH paired with complete command metadata.
    ///
    /// Typed VANISHED responses are retained in `metadata.events()` rather
    /// than in the returned FETCH vector.
    pub async fn uid_fetch_changedsince_detailed(
        &mut self,
        sequence: &SequenceSet,
        items: &str,
        modseq: u64,
        vanished: bool,
    ) -> Result<OperationResult<Vec<FetchResponse>>> {
        let args = crate::command::uid_fetch_changedsince(sequence, items, modseq, vanished)?;
        let result = self.execute_checked(&args, false).await?;
        let fetched = fetch_responses_from_result(&result);
        validate_uid_fetch_responses(&fetched)?;
        Ok(OperationResult::new(fetched, result))
    }

    pub async fn fetch_streaming<F>(
        &mut self,
        sequence: &SequenceSet,
        items: &str,
        on_chunk: F,
    ) -> Result<Vec<FetchResponse>>
    where
        F: for<'chunk> FnMut(FetchChunk<'chunk>) -> Result<()>,
    {
        Ok(self
            .fetch_streaming_detailed(sequence, items, on_chunk)
            .await?
            .value)
    }

    /// Streaming FETCH paired with all untagged events observed during the command.
    pub async fn fetch_streaming_detailed<F>(
        &mut self,
        sequence: &SequenceSet,
        items: &str,
        on_chunk: F,
    ) -> Result<OperationResult<Vec<FetchResponse>>>
    where
        F: for<'chunk> FnMut(FetchChunk<'chunk>) -> Result<()>,
    {
        let args = crate::command::fetch(sequence, items)?;
        self.fetch_streaming_command(&args, false, on_chunk).await
    }

    /// UID FETCH with body literals delivered incrementally.
    ///
    /// In addition to the `fetch_streaming` representation rules, parsed FETCH
    /// responses must contain their implicit UID item, matching `uid_fetch`.
    pub async fn uid_fetch_streaming<F>(
        &mut self,
        sequence: &SequenceSet,
        items: &str,
        on_chunk: F,
    ) -> Result<Vec<FetchResponse>>
    where
        F: for<'chunk> FnMut(FetchChunk<'chunk>) -> Result<()>,
    {
        Ok(self
            .uid_fetch_streaming_detailed(sequence, items, on_chunk)
            .await?
            .value)
    }

    /// Streaming UID FETCH paired with all untagged events observed during the command.
    pub async fn uid_fetch_streaming_detailed<F>(
        &mut self,
        sequence: &SequenceSet,
        items: &str,
        on_chunk: F,
    ) -> Result<OperationResult<Vec<FetchResponse>>>
    where
        F: for<'chunk> FnMut(FetchChunk<'chunk>) -> Result<()>,
    {
        let args = crate::command::uid_fetch(sequence, items)?;
        self.fetch_streaming_command(&args, true, on_chunk).await
    }

    async fn fetch_streaming_command<F>(
        &mut self,
        args: &str,
        require_uid: bool,
        mut on_chunk: F,
    ) -> Result<OperationResult<Vec<FetchResponse>>>
    where
        F: for<'chunk> FnMut(FetchChunk<'chunk>) -> Result<()>,
    {
        if self.inner.idle_tag.is_some() {
            return Err(Error::Protocol(
                "cannot execute another command while IDLE is active".into(),
            ));
        }

        match self.inner.command_timeout {
            Some(duration) => match tokio_timeout(
                duration,
                self.fetch_streaming_command_inner(args, require_uid, &mut on_chunk),
            )
            .await
            {
                Ok(result) => result,
                Err(_) => {
                    self.inner.poison_after_timeout();
                    Err(Error::Timeout(
                        "FETCH timed out; the connection is no longer usable".into(),
                    ))
                }
            },
            None => {
                self.fetch_streaming_command_inner(args, require_uid, &mut on_chunk)
                    .await
            }
        }
    }

    async fn fetch_streaming_command_inner<F>(
        &mut self,
        args: &str,
        require_uid: bool,
        on_chunk: &mut F,
    ) -> Result<OperationResult<Vec<FetchResponse>>>
    where
        F: for<'chunk> FnMut(FetchChunk<'chunk>) -> Result<()>,
    {
        let tag = self.inner.next_tag();
        self.inner.write_command(&tag, args).await?;
        let mut responses = Vec::new();

        loop {
            let mut handler = FetchStreamHandler::new(&mut *on_chunk);
            match self
                .inner
                .read_response_streaming_literals(&mut handler)
                .await?
            {
                Response::Untagged(response) => {
                    if let Some(text) = untagged_bye_text(&response) {
                        self.inner.poison_connection().await;
                        return Err(Error::Protocol(format!(
                            "server closed the connection with BYE during FETCH: {text}"
                        )));
                    }
                    responses.push(response);
                }
                Response::Continuation { .. } => {
                    self.inner.poison_connection().await;
                    return Err(Error::UnexpectedResponse(
                        "server requested continuation data for a FETCH command".into(),
                    ));
                }
                Response::Tagged {
                    tag: response_tag,
                    status,
                    code,
                    text,
                } if response_tag == tag => {
                    let result = CommandResult {
                        status,
                        code,
                        text,
                        responses,
                    };
                    self.inner.observe_command_result(args, &result);
                    if result.status == Status::Ok {
                        self.inner.record_capabilities_from_result(&result);
                    }
                    if result.server_closed() {
                        self.inner.poison_connection().await;
                    }
                    let result = ensure_success(result, false)?;
                    let fetched = fetch_responses_from_result(&result);
                    if require_uid {
                        validate_uid_fetch_responses(&fetched)?;
                    }
                    return Ok(OperationResult::new(fetched, result));
                }
                Response::Tagged {
                    tag: response_tag, ..
                } => {
                    self.inner.poison_connection().await;
                    return Err(Error::Protocol(format!(
                        "received tagged response for '{response_tag}' while waiting for FETCH tag '{tag}'"
                    )));
                }
            }
        }
    }

    pub async fn uid_fetch(
        &mut self,
        sequence: &SequenceSet,
        items: &str,
    ) -> Result<Vec<FetchResponse>> {
        Ok(self.uid_fetch_detailed(sequence, items).await?.value)
    }

    /// UID FETCH paired with all untagged events observed during the command.
    ///
    /// FETCH responses returned as the operation value must contain their
    /// implicit UID item. Because this serialized client cannot perfectly
    /// distinguish solicited FETCH data from concurrent unsolicited FETCH
    /// updates without server cooperation, a UID-less FETCH response during
    /// this command is rejected as unexpected rather than silently treated as
    /// a UID FETCH result.
    pub async fn uid_fetch_detailed(
        &mut self,
        sequence: &SequenceSet,
        items: &str,
    ) -> Result<OperationResult<Vec<FetchResponse>>> {
        let args = crate::command::uid_fetch(sequence, items)?;
        let result = self.execute_checked(&args, false).await?;
        let fetched = fetch_responses_from_result(&result);
        validate_uid_fetch_responses(&fetched)?;
        Ok(OperationResult::new(fetched, result))
    }

    pub async fn store(
        &mut self,
        sequence: &SequenceSet,
        operation: &str,
        flags: &[&str],
    ) -> Result<Vec<FetchResponse>> {
        Ok(self.store_detailed(sequence, operation, flags).await?.value)
    }

    /// STORE paired with all untagged events observed during the command.
    pub async fn store_detailed(
        &mut self,
        sequence: &SequenceSet,
        operation: &str,
        flags: &[&str],
    ) -> Result<OperationResult<Vec<FetchResponse>>> {
        let args = crate::command::store(sequence, operation, flags)?;
        let result = self.execute_checked(&args, false).await?;
        let fetched = fetch_responses_from_result(&result);
        Ok(OperationResult::new(fetched, result))
    }

    pub async fn uid_store(
        &mut self,
        sequence: &SequenceSet,
        operation: &str,
        flags: &[&str],
    ) -> Result<Vec<FetchResponse>> {
        Ok(self
            .uid_store_detailed(sequence, operation, flags)
            .await?
            .value)
    }

    /// UID STORE paired with all untagged events observed during the command.
    pub async fn uid_store_detailed(
        &mut self,
        sequence: &SequenceSet,
        operation: &str,
        flags: &[&str],
    ) -> Result<OperationResult<Vec<FetchResponse>>> {
        let args = crate::command::uid_store(sequence, operation, flags)?;
        let result = self.execute_checked(&args, false).await?;
        let fetched = fetch_responses_from_result(&result);
        Ok(OperationResult::new(fetched, result))
    }

    /// STORE conditional on the UNCHANGEDSINCE mod-sequence.
    pub async fn store_unchangedsince(
        &mut self,
        sequence: &SequenceSet,
        modseq: u64,
        operation: &str,
        flags: &[&str],
    ) -> Result<Vec<FetchResponse>> {
        Ok(self
            .store_unchangedsince_detailed(sequence, modseq, operation, flags)
            .await?
            .value)
    }

    /// UNCHANGEDSINCE STORE paired with complete command metadata.
    pub async fn store_unchangedsince_detailed(
        &mut self,
        sequence: &SequenceSet,
        modseq: u64,
        operation: &str,
        flags: &[&str],
    ) -> Result<OperationResult<Vec<FetchResponse>>> {
        let args = crate::command::store_unchangedsince(sequence, modseq, operation, flags)?;
        let result = self.execute_checked(&args, false).await?;
        let fetched = fetch_responses_from_result(&result);
        Ok(OperationResult::new(fetched, result))
    }

    /// UID STORE conditional on the UNCHANGEDSINCE mod-sequence.
    pub async fn uid_store_unchangedsince(
        &mut self,
        sequence: &SequenceSet,
        modseq: u64,
        operation: &str,
        flags: &[&str],
    ) -> Result<Vec<FetchResponse>> {
        Ok(self
            .uid_store_unchangedsince_detailed(sequence, modseq, operation, flags)
            .await?
            .value)
    }

    /// UNCHANGEDSINCE UID STORE paired with complete command metadata.
    pub async fn uid_store_unchangedsince_detailed(
        &mut self,
        sequence: &SequenceSet,
        modseq: u64,
        operation: &str,
        flags: &[&str],
    ) -> Result<OperationResult<Vec<FetchResponse>>> {
        let args = crate::command::uid_store_unchangedsince(sequence, modseq, operation, flags)?;
        let result = self.execute_checked(&args, false).await?;
        let fetched = fetch_responses_from_result(&result);
        Ok(OperationResult::new(fetched, result))
    }

    pub async fn append(
        &mut self,
        mailbox: &str,
        flags: &[&str],
        internal_date: Option<&str>,
        message: &[u8],
    ) -> Result<()> {
        self.append_detailed(mailbox, flags, internal_date, message)
            .await?;
        Ok(())
    }

    /// APPEND paired with complete command metadata.
    ///
    /// Use `metadata.append_uid()` or inspect `metadata.code` to retrieve an
    /// APPENDUID response code instead of losing it.
    pub async fn append_detailed(
        &mut self,
        mailbox: &str,
        flags: &[&str],
        internal_date: Option<&str>,
        message: &[u8],
    ) -> Result<OperationResult<()>> {
        let mut message = message;
        self.append_streaming_detailed(mailbox, flags, internal_date, message.len(), &mut message)
            .await
    }

    /// Stream an APPEND message from an asynchronous reader.
    ///
    /// Exactly `message_len` bytes are read and sent as the APPEND literal;
    /// any additional bytes remain unread in `message`. The command still uses
    /// a synchronizing literal and therefore waits for server permission before
    /// sending message data, preserving IMAP4rev1 interoperability. If the
    /// reader ends or fails before the advertised length, the literal cannot be
    /// aborted safely on the wire, so the connection is poisoned and closed.
    pub async fn append_streaming<R>(
        &mut self,
        mailbox: &str,
        flags: &[&str],
        internal_date: Option<&str>,
        message_len: usize,
        message: &mut R,
    ) -> Result<()>
    where
        R: AsyncRead + Unpin + ?Sized,
    {
        self.append_streaming_detailed(mailbox, flags, internal_date, message_len, message)
            .await?;
        Ok(())
    }

    /// Streaming APPEND paired with complete command metadata.
    ///
    /// Use `metadata.append_uid()` or inspect `metadata.code` to retrieve an
    /// APPENDUID response code instead of losing it.
    pub async fn append_streaming_detailed<R>(
        &mut self,
        mailbox: &str,
        flags: &[&str],
        internal_date: Option<&str>,
        message_len: usize,
        message: &mut R,
    ) -> Result<OperationResult<()>>
    where
        R: AsyncRead + Unpin + ?Sized,
    {
        let args =
            crate::command::append_prefix(mailbox, flags, internal_date, message_len, false)?;
        if self.inner.idle_tag.is_some() {
            return Err(Error::Protocol(
                "cannot execute another command while IDLE is active".into(),
            ));
        }

        let command_timeout = self.inner.command_timeout;
        match command_timeout {
            Some(duration) => match tokio_timeout(
                duration,
                self.append_streaming_detailed_inner(&args, message_len, message),
            )
            .await
            {
                Ok(result) => result,
                Err(_) => {
                    self.inner.poison_after_timeout();
                    Err(Error::Timeout(
                        "APPEND timed out; the connection is no longer usable".into(),
                    ))
                }
            },
            None => {
                self.append_streaming_detailed_inner(&args, message_len, message)
                    .await
            }
        }
    }

    async fn append_streaming_detailed_inner<R>(
        &mut self,
        args: &str,
        message_len: usize,
        message: &mut R,
    ) -> Result<OperationResult<()>>
    where
        R: AsyncRead + Unpin + ?Sized,
    {
        let tag = self.inner.next_tag();
        self.inner.write_command(&tag, args).await?;
        let mut responses = Vec::new();

        loop {
            match self.inner.read_response().await? {
                Response::Untagged(response) => {
                    if let Some(text) = untagged_bye_text(&response) {
                        self.inner.poison_connection().await;
                        return Err(Error::Protocol(format!(
                            "server closed the connection with BYE during APPEND: {text}"
                        )));
                    }
                    responses.push(response);
                }
                Response::Continuation { .. } => {
                    self.inner
                        .write_literal_from_reader(message, message_len)
                        .await?;
                    let result = self
                        .inner
                        .finish_command_result(&tag, responses, false)
                        .await?;
                    let result = ensure_success(result, false)?;
                    return Ok(OperationResult::new((), result));
                }
                Response::Tagged {
                    tag: response_tag,
                    status,
                    code,
                    text,
                    ..
                } if response_tag == tag => {
                    return match status {
                        Status::No | Status::Bad => {
                            self.inner
                                .observe_rejected_append_events(&responses, code.as_ref());
                            Err(Error::CommandFailed {
                                status: status.as_str().to_owned(),
                                text,
                                response_code: code,
                            })
                        }
                        _ => Err(Error::UnexpectedResponse(
                            "APPEND completed before the server accepted the message literal"
                                .into(),
                        )),
                    };
                }
                Response::Tagged {
                    tag: response_tag, ..
                } => {
                    self.inner.poison_connection().await;
                    return Err(Error::Protocol(format!(
                        "received tagged response for '{response_tag}' while waiting for APPEND tag '{tag}'"
                    )));
                }
            }
        }
    }

    /// Append multiple independent messages atomically in one APPEND command.
    ///
    /// Messages are transmitted in vector order. Each synchronizing literal is
    /// sent only after its own continuation request, preserving IMAP4rev1 wire
    /// ordering. Appending more than one message requires the server
    /// MULTIAPPEND capability; refresh CAPABILITY before using this API. A
    /// one-element vector remains valid base APPEND syntax and does not require
    /// that extension.
    ///
    /// Use `AppendMessage::bytes` for in-memory payloads and
    /// `AppendMessage::reader` for streaming payloads. Both forms may be mixed.
    /// Streaming readers are consumed only after the server accepts their
    /// corresponding literal, exactly `message_len` bytes are read, and a short
    /// or failing reader poisons the connection because a partially written
    /// literal cannot be completed safely.
    pub async fn append_multi(
        &mut self,
        mailbox: &str,
        messages: Vec<AppendMessage<'_>>,
    ) -> Result<()> {
        self.append_multi_detailed(mailbox, messages).await?;
        Ok(())
    }

    /// MULTIAPPEND paired with complete command metadata.
    ///
    /// Use `metadata.append_uid_set()` for the MULTIAPPEND UID-set form of
    /// APPENDUID or `metadata.append_uid()` when the server returns the
    /// single-message form. All untagged responses received before the tagged
    /// completion are retained in wire order.
    pub async fn append_multi_detailed(
        &mut self,
        mailbox: &str,
        messages: Vec<AppendMessage<'_>>,
    ) -> Result<OperationResult<()>> {
        let prefixes = self.validate_append_multi_messages(&messages)?;
        let args = format!(
            "APPEND {}{}",
            crate::command::quote_astring(mailbox)?,
            prefixes[0]
        );
        if self.inner.idle_tag.is_some() {
            return Err(Error::Protocol(
                "cannot execute another command while IDLE is active".into(),
            ));
        }

        let command_timeout = self.inner.command_timeout;
        match command_timeout {
            Some(duration) => match tokio_timeout(
                duration,
                self.append_multi_detailed_inner(&args, messages, &prefixes),
            )
            .await
            {
                Ok(result) => result,
                Err(_) => {
                    self.inner.poison_after_timeout();
                    Err(Error::Timeout(
                        "MULTIAPPEND timed out; the connection is no longer usable".into(),
                    ))
                }
            },
            None => {
                self.append_multi_detailed_inner(&args, messages, &prefixes)
                    .await
            }
        }
    }

    fn validate_append_multi_messages(
        &self,
        messages: &[AppendMessage<'_>],
    ) -> Result<Vec<String>> {
        if messages.is_empty() {
            return Err(Error::InvalidInput(
                "MULTIAPPEND requires at least one message".into(),
            ));
        }
        if messages.len() > 1 && !self.inner.capability_snapshot.supports("MULTIAPPEND") {
            return Err(Error::InvalidInput(
                "appending multiple messages in one command requires the server MULTIAPPEND capability; refresh CAPABILITY before use".into(),
            ));
        }

        let mut prefixes = Vec::with_capacity(messages.len());
        for message in messages {
            let message_len = message.len();
            if message.literal_kind == AppendLiteralKind::Literal8
                && !self.inner.capability_snapshot.supports("BINARY")
            {
                return Err(Error::InvalidInput(
                    "APPEND literal8 requires the server BINARY capability".into(),
                ));
            }

            if message.non_synchronizing {
                if matches!(&message.data, AppendData::Reader { .. }) {
                    return Err(Error::InvalidInput(
                        "streaming MULTIAPPEND messages must use synchronizing literals".into(),
                    ));
                }
                if message.literal_kind == AppendLiteralKind::Literal8
                    && !self.inner.capability_snapshot.supports("LITERAL+")
                    && !self.inner.capability_snapshot.supports("LITERAL-")
                {
                    return Err(Error::InvalidInput(
                        "non-synchronizing literal8 requires explicit LITERAL+ or LITERAL- support in addition to BINARY".into(),
                    ));
                }
                self.validate_non_synchronizing_append_literal(message_len)?;
            }

            if message.literal_kind == AppendLiteralKind::Literal
                && let AppendData::Bytes(bytes) = &message.data
                && bytes.contains(&0)
            {
                return Err(Error::InvalidInput(
                    "ordinary APPEND literals must not contain NUL; use literal8 instead".into(),
                ));
            }

            prefixes.push(crate::command::append_message_prefix(
                message.flags,
                message.internal_date,
                message_len,
                message.literal_kind,
                message.non_synchronizing,
            )?);
        }
        Ok(prefixes)
    }

    fn validate_non_synchronizing_append_literal(&self, message_len: usize) -> Result<()> {
        let snapshot = &self.inner.capability_snapshot;
        if snapshot.supports("LITERAL+") {
            return Ok(());
        }

        let limited_literals =
            snapshot.revision() == ImapRevision::Rev2 || snapshot.supports("LITERAL-");
        if limited_literals && message_len <= 4096 {
            return Ok(());
        }

        Err(Error::InvalidInput(
            "non-synchronizing APPEND literals require IMAP4rev2, LITERAL+, or LITERAL-; literals over 4096 octets require LITERAL+".into(),
        ))
    }

    async fn wait_for_append_continuation(
        &mut self,
        tag: &str,
        responses: &mut Vec<UntaggedResponse>,
    ) -> Result<AppendContinuation> {
        loop {
            match self.inner.read_response().await? {
                Response::Untagged(response) => {
                    if let Some(text) = untagged_bye_text(&response) {
                        self.inner.poison_connection().await;
                        return Err(Error::Protocol(format!(
                            "server closed the connection with BYE during APPEND: {text}"
                        )));
                    }
                    responses.push(response);
                }
                Response::Continuation { .. } => return Ok(AppendContinuation::Ready),
                Response::Tagged {
                    tag: response_tag,
                    status,
                    code,
                    text,
                    ..
                } if response_tag == tag => {
                    return match status {
                        Status::No | Status::Bad => {
                            Ok(AppendContinuation::Rejected { status, code, text })
                        }
                        _ => Err(Error::UnexpectedResponse(
                            "APPEND completed before the server accepted the message literal"
                                .into(),
                        )),
                    };
                }
                Response::Tagged {
                    tag: response_tag, ..
                } => {
                    self.inner.poison_connection().await;
                    return Err(Error::Protocol(format!(
                        "received tagged response for '{response_tag}' while waiting for APPEND tag '{tag}'"
                    )));
                }
            }
        }
    }

    async fn write_append_message_payload(
        &mut self,
        message: &mut AppendMessage<'_>,
    ) -> Result<()> {
        let message_len = message.len();
        match &mut message.data {
            AppendData::Bytes(bytes) => {
                let mut bytes = *bytes;
                self.inner
                    .write_literal_payload_from_reader(&mut bytes, message_len)
                    .await
            }
            AppendData::Reader { reader, .. } => {
                self.inner
                    .write_literal_payload_from_reader(&mut **reader, message_len)
                    .await
            }
        }
    }

    async fn append_multi_detailed_inner(
        &mut self,
        args: &str,
        mut messages: Vec<AppendMessage<'_>>,
        prefixes: &[String],
    ) -> Result<OperationResult<()>> {
        let tag = self.inner.next_tag();
        self.inner.write_command(&tag, args).await?;
        let mut responses = Vec::new();

        for index in 0..messages.len() {
            if !messages[index].non_synchronizing {
                match self
                    .wait_for_append_continuation(&tag, &mut responses)
                    .await?
                {
                    AppendContinuation::Ready => {}
                    AppendContinuation::Rejected { status, code, text } => {
                        self.inner
                            .observe_rejected_append_events(&responses, code.as_ref());
                        return Err(Error::CommandFailed {
                            status: status.as_str().to_owned(),
                            text,
                            response_code: code,
                        });
                    }
                }
            }

            self.write_append_message_payload(&mut messages[index])
                .await?;

            if index + 1 == messages.len() {
                self.inner.write_bytes(b"\r\n").await?;
            } else {
                let mut suffix = Vec::with_capacity(prefixes[index + 1].len() + "\r\n".len());
                suffix.extend_from_slice(prefixes[index + 1].as_bytes());
                suffix.extend_from_slice(b"\r\n");
                self.inner.write_bytes(&suffix).await?;
            }
        }

        let result = self
            .inner
            .finish_command_result(&tag, responses, false)
            .await?;
        let result = ensure_success(result, false)?;
        Ok(OperationResult::new((), result))
    }

    pub async fn copy(&mut self, sequence: &SequenceSet, mailbox: &str) -> Result<()> {
        self.copy_detailed(sequence, mailbox).await?;
        Ok(())
    }

    /// COPY paired with complete command metadata.
    ///
    /// Use `metadata.copy_uid()` or inspect `metadata.code` to retrieve a
    /// COPYUID response code instead of losing it.
    pub async fn copy_detailed(
        &mut self,
        sequence: &SequenceSet,
        mailbox: &str,
    ) -> Result<OperationResult<()>> {
        self.execute_unit_detailed(&crate::command::copy(sequence, mailbox)?)
            .await
    }

    pub async fn uid_copy(&mut self, sequence: &SequenceSet, mailbox: &str) -> Result<()> {
        self.uid_copy_detailed(sequence, mailbox).await?;
        Ok(())
    }

    /// UID COPY paired with complete command metadata, including COPYUID.
    pub async fn uid_copy_detailed(
        &mut self,
        sequence: &SequenceSet,
        mailbox: &str,
    ) -> Result<OperationResult<()>> {
        self.execute_unit_detailed(&crate::command::uid_copy(sequence, mailbox)?)
            .await
    }

    pub async fn move_messages(&mut self, sequence: &SequenceSet, mailbox: &str) -> Result<()> {
        self.move_messages_detailed(sequence, mailbox).await?;
        Ok(())
    }

    /// MOVE paired with complete command metadata.
    ///
    /// COPYUID is available through `metadata.copy_uid()`. EXPUNGE events in
    /// the metadata contain message sequence numbers, never UIDs.
    pub async fn move_messages_detailed(
        &mut self,
        sequence: &SequenceSet,
        mailbox: &str,
    ) -> Result<OperationResult<()>> {
        self.execute_unit_detailed(&crate::command::move_messages(sequence, mailbox)?)
            .await
    }

    pub async fn uid_move(&mut self, sequence: &SequenceSet, mailbox: &str) -> Result<()> {
        self.uid_move_detailed(sequence, mailbox).await?;
        Ok(())
    }

    /// UID MOVE paired with complete command metadata.
    ///
    /// The command input is a UID set and COPYUID describes copied UIDs, but
    /// EXPUNGE events in the metadata are message sequence numbers, never UIDs.
    pub async fn uid_move_detailed(
        &mut self,
        sequence: &SequenceSet,
        mailbox: &str,
    ) -> Result<OperationResult<()>> {
        self.execute_unit_detailed(&crate::command::uid_move(sequence, mailbox)?)
            .await
    }

    pub async fn idle_start(&mut self) -> Result<()> {
        if self.inner.idle_tag.is_some() {
            return Err(Error::Protocol("IDLE is already active".into()));
        }

        let command_timeout = self.inner.command_timeout;
        match command_timeout {
            Some(duration) => match tokio_timeout(duration, self.idle_start_inner()).await {
                Ok(result) => result,
                Err(_) => {
                    self.inner.poison_after_timeout();
                    Err(Error::Timeout(
                        "IDLE startup timed out; the connection is no longer usable".into(),
                    ))
                }
            },
            None => self.idle_start_inner().await,
        }
    }

    async fn idle_start_inner(&mut self) -> Result<()> {
        let tag = self.inner.next_tag();
        self.inner.write_command(&tag, "IDLE").await?;

        loop {
            match self.inner.read_response().await? {
                Response::Continuation { .. } => {
                    self.inner.idle_tag = Some(tag);
                    return Ok(());
                }
                Response::Untagged(response) => {
                    if let Some(text) = untagged_bye_text(&response) {
                        self.inner.poison_connection().await;
                        return Err(Error::Protocol(format!(
                            "server closed the connection with BYE while starting IDLE: {text}"
                        )));
                    }
                    self.inner.observe_untagged_mailbox_event(&response);
                    self.inner.pending_untagged.push_back(response);
                }
                Response::Tagged {
                    tag: response_tag,
                    status,
                    code,
                    text,
                    ..
                } if response_tag == tag => {
                    return match status {
                        Status::No | Status::Bad => Err(Error::CommandFailed {
                            status: status.as_str().to_owned(),
                            text,
                            response_code: code,
                        }),
                        _ => Err(Error::UnexpectedResponse(
                            "IDLE completed before the server sent a continuation response".into(),
                        )),
                    };
                }
                Response::Tagged {
                    tag: response_tag, ..
                } => {
                    self.inner.poison_connection().await;
                    return Err(Error::Protocol(format!(
                        "received tagged response for '{response_tag}' while starting IDLE tag '{tag}'"
                    )));
                }
            }
        }
    }

    pub async fn idle_next(&mut self) -> Result<UntaggedResponse> {
        self.inner.ensure_writable()?;
        let Some(tag) = self.inner.idle_tag.clone() else {
            return Err(Error::Protocol("IDLE is not active".into()));
        };

        if let Some(response) = self.inner.pending_untagged.pop_front() {
            return Ok(response);
        }

        if let Some(duration) = self.inner.idle_timeout {
            match tokio_timeout(duration, self.inner.stream.fill_buf()).await {
                Ok(Ok(_bytes)) => {}
                Ok(Err(error)) => {
                    self.inner.poisoned = true;
                    return Err(error.into());
                }
                Err(_) => {
                    return Err(Error::Timeout(
                        "no IDLE response bytes arrived before the configured idle timeout".into(),
                    ));
                }
            }
        }

        match self.inner.read_response().await? {
            Response::Untagged(response) => {
                if let Some(text) = untagged_bye_text(&response) {
                    self.inner.idle_tag = None;
                    self.inner.poison_connection().await;
                    return Err(Error::Protocol(format!(
                        "server closed the connection with BYE during IDLE: {text}"
                    )));
                }
                self.inner.observe_untagged_mailbox_event(&response);
                Ok(response)
            }
            Response::Continuation { .. } => {
                self.inner.idle_tag = None;
                self.inner.poison_connection().await;
                Err(Error::UnexpectedResponse(
                    "received an unexpected continuation response during IDLE".into(),
                ))
            }
            Response::Tagged {
                tag: response_tag, ..
            } if response_tag == tag => {
                self.inner.idle_tag = None;
                Err(Error::Protocol(
                    "IDLE completed before the client sent DONE".into(),
                ))
            }
            Response::Tagged {
                tag: response_tag, ..
            } => {
                self.inner.poison_connection().await;
                Err(Error::Protocol(format!(
                    "received tagged response for '{response_tag}' while waiting in IDLE tag '{tag}'"
                )))
            }
        }
    }

    pub async fn idle_stop(&mut self) -> Result<()> {
        let operation = self.idle_stop_detailed().await?;
        for response in operation.metadata.responses {
            self.inner.pending_untagged.push_back(response);
        }
        Ok(())
    }

    /// Stop IDLE and return the tagged completion metadata.
    ///
    /// Untagged responses received while DONE is completing are present in
    /// `metadata.responses`. They are IDLE-session events, not events belonging
    /// to whichever command runs next.
    pub async fn idle_stop_detailed(&mut self) -> Result<OperationResult<()>> {
        if self.inner.idle_tag.is_none() {
            return Err(Error::Protocol("IDLE is not active".into()));
        }

        let command_timeout = self.inner.command_timeout;
        match command_timeout {
            Some(duration) => {
                match tokio_timeout(duration, self.idle_stop_detailed_inner()).await {
                    Ok(result) => result,
                    Err(_) => {
                        self.inner.poison_after_timeout();
                        Err(Error::Timeout(
                            "IDLE shutdown timed out; the connection is no longer usable".into(),
                        ))
                    }
                }
            }
            None => self.idle_stop_detailed_inner().await,
        }
    }

    async fn idle_stop_detailed_inner(&mut self) -> Result<OperationResult<()>> {
        let Some(tag) = self.inner.idle_tag.take() else {
            return Err(Error::Protocol("IDLE is not active".into()));
        };

        self.inner.write_done().await?;
        let mut responses = Vec::new();

        loop {
            match self.inner.read_response().await? {
                Response::Untagged(response) => {
                    if let Some(text) = untagged_bye_text(&response) {
                        self.inner.poison_connection().await;
                        return Err(Error::Protocol(format!(
                            "server closed the connection with BYE while stopping IDLE: {text}"
                        )));
                    }
                    self.inner.observe_untagged_mailbox_event(&response);
                    responses.push(response);
                }
                Response::Continuation { .. } => {
                    self.inner.poison_connection().await;
                    return Err(Error::UnexpectedResponse(
                        "received an unexpected continuation response while stopping IDLE".into(),
                    ));
                }
                Response::Tagged {
                    tag: response_tag,
                    status,
                    code,
                    text,
                } if response_tag == tag => {
                    return match status {
                        Status::Ok => {
                            let result = CommandResult {
                                status,
                                code,
                                text,
                                responses,
                            };
                            self.inner.record_capabilities_from_result(&result);
                            Ok(OperationResult::new((), result))
                        }
                        Status::No | Status::Bad => Err(Error::CommandFailed {
                            status: status.as_str().to_owned(),
                            text,
                            response_code: code,
                        }),
                        _ => Err(Error::UnexpectedResponse(
                            "IDLE completed with an invalid tagged status".into(),
                        )),
                    };
                }
                Response::Tagged {
                    tag: response_tag, ..
                } => {
                    self.inner.poison_connection().await;
                    return Err(Error::Protocol(format!(
                        "received tagged response for '{response_tag}' while stopping IDLE tag '{tag}'"
                    )));
                }
            }
        }
    }

    pub async fn noop(&mut self) -> Result<()> {
        self.noop_detailed().await?;
        Ok(())
    }

    /// NOOP paired with complete command metadata.
    pub async fn noop_detailed(&mut self) -> Result<OperationResult<()>> {
        self.execute_unit_detailed("NOOP").await
    }

    pub async fn logout(&mut self) -> Result<()> {
        self.logout_detailed().await?;
        Ok(())
    }

    /// LOGOUT paired with complete command metadata.
    ///
    /// An untagged BYE is expected before the LOGOUT completion and is exposed
    /// in the metadata. It still marks the connection closed: later commands
    /// fail locally without writing to the server.
    pub async fn logout_detailed(&mut self) -> Result<OperationResult<()>> {
        let operation = self.execute_unit_detailed("LOGOUT").await?;
        // LOGOUT moves the session to logout state after the tagged completion,
        // even if a noncompliant server omitted the required untagged BYE.
        // Never allow later commands on this object.
        self.inner.poison_connection().await;
        Ok(operation)
    }

    async fn authenticate_sasl(
        &mut self,
        mechanism: &str,
        initial_response: String,
    ) -> Result<OperationResult<()>> {
        if self.inner.preauthenticated {
            return Err(Error::Protocol(format!(
                "AUTHENTICATE {mechanism} is not valid after a PREAUTH greeting"
            )));
        }
        if self.inner.idle_tag.is_some() {
            return Err(Error::Protocol(
                "cannot execute another command while IDLE is active".into(),
            ));
        }

        let use_initial_response = self.inner.capability_snapshot.supports_sasl_ir();
        let initial_response_argument = use_initial_response.then_some(initial_response.as_str());
        let args = crate::command::authenticate(mechanism, initial_response_argument)?;
        let command_timeout = self.inner.command_timeout;
        let result = match command_timeout {
            Some(duration) => match tokio_timeout(
                duration,
                self.execute_authenticate(
                    &args,
                    mechanism,
                    &initial_response,
                    use_initial_response,
                ),
            )
            .await
            {
                Ok(result) => result,
                Err(_) => {
                    self.inner.poison_after_timeout();
                    return Err(Error::Timeout(format!(
                        "AUTHENTICATE {mechanism} timed out; the connection is no longer usable"
                    )));
                }
            },
            None => {
                self.execute_authenticate(&args, mechanism, &initial_response, use_initial_response)
                    .await
            }
        };
        let result = result?;
        Ok(OperationResult::new((), result))
    }

    async fn execute_authenticate(
        &mut self,
        command_args: &str,
        mechanism: &str,
        initial_response: &str,
        initial_response_sent_inline: bool,
    ) -> Result<CommandResult> {
        self.inner.ensure_writable()?;
        let tag = self.inner.next_tag();
        self.inner.write_command(&tag, command_args).await?;

        let mut responses = Vec::new();
        let mut must_send_initial = !initial_response_sent_inline;

        loop {
            match self.inner.read_response().await? {
                Response::Untagged(response) => {
                    if let Some(text) = untagged_bye_text(&response) {
                        self.inner.poison_connection().await;
                        return Err(Error::Protocol(format!(
                            "server closed the connection with BYE during {mechanism} authentication: {text}"
                        )));
                    }
                    responses.push(response);
                }
                Response::Continuation { .. } => {
                    if must_send_initial {
                        self.inner.write_response_line(initial_response).await?;
                        must_send_initial = false;
                    } else {
                        if let Err(error) = self.inner.write_response_line("*").await {
                            self.inner.poison_connection().await;
                            return Err(error);
                        }
                        if let Err(error) = self.inner.discard_authentication_completion(&tag).await
                        {
                            self.inner.poison_connection().await;
                            return Err(error);
                        }
                        return Err(Error::UnexpectedResponse(format!(
                            "server sent an unsupported additional SASL challenge during {mechanism} authentication"
                        )));
                    }
                }
                Response::Tagged {
                    tag: response_tag,
                    status,
                    code,
                    text,
                } if response_tag == tag => {
                    let result = CommandResult {
                        status,
                        code,
                        text,
                        responses,
                    };
                    if result.status == Status::Ok {
                        self.inner.record_capabilities_from_result(&result);
                    }
                    return ensure_success(result, true);
                }
                Response::Tagged {
                    tag: response_tag, ..
                } => {
                    self.inner.poison_connection().await;
                    return Err(Error::Protocol(format!(
                        "received tagged response for '{response_tag}' while waiting for AUTHENTICATE tag '{tag}'"
                    )));
                }
            }
        }
    }

    async fn execute_serialized_checked(
        &mut self,
        serialized: &crate::command::SerializedCommand,
        operation: &str,
    ) -> Result<CommandResult> {
        let result = self.execute_serialized(serialized, operation).await?;
        ensure_success(result, false)
    }

    async fn execute_serialized(
        &mut self,
        serialized: &crate::command::SerializedCommand,
        operation: &str,
    ) -> Result<CommandResult> {
        if self.inner.idle_tag.is_some() {
            return Err(Error::Protocol(
                "cannot execute another command while IDLE is active".into(),
            ));
        }

        let command_timeout = self.inner.command_timeout;
        match command_timeout {
            Some(duration) => match tokio_timeout(
                duration,
                self.execute_serialized_inner(serialized, operation),
            )
            .await
            {
                Ok(result) => result,
                Err(_) => {
                    self.inner.poison_after_timeout();
                    Err(Error::Timeout(format!(
                        "{operation} timed out; the connection is no longer usable"
                    )))
                }
            },
            None => self.execute_serialized_inner(serialized, operation).await,
        }
    }

    async fn execute_serialized_inner(
        &mut self,
        serialized: &crate::command::SerializedCommand,
        operation: &str,
    ) -> Result<CommandResult> {
        if !serialized.has_literals() {
            let args = serialized.as_inline_str().ok_or_else(|| {
                Error::Protocol(format!(
                    "{operation} serialization produced invalid inline command bytes"
                ))
            })?;
            return self.execute_inner(args).await;
        }

        let bytes = serialized.bytes();
        let tag = self.inner.next_tag();
        let mut responses = Vec::new();
        let mut position = 0_usize;
        let mut first_fragment = true;

        for literal in serialized.literal_payloads() {
            if literal.start < position || literal.end > bytes.len() || literal.start > literal.end
            {
                return Err(Error::Protocol(format!(
                    "{operation} serialization contains invalid literal boundaries"
                )));
            }

            self.inner
                .write_command_fragment(
                    first_fragment.then_some(tag.as_str()),
                    &bytes[position..literal.start],
                    false,
                )
                .await?;
            first_fragment = false;

            loop {
                match self.inner.read_response().await? {
                    Response::Untagged(response) => {
                        if let Some(text) = untagged_bye_text(&response) {
                            self.inner.poison_connection().await;
                            return Err(Error::Protocol(format!(
                                "server closed the connection with BYE during {operation}: {text}"
                            )));
                        }
                        responses.push(response);
                    }
                    Response::Continuation { .. } => break,
                    Response::Tagged {
                        tag: response_tag,
                        status,
                        code,
                        text,
                    } if response_tag == tag => {
                        let result = CommandResult {
                            status,
                            code,
                            text,
                            responses,
                        };
                        if result.status == Status::Ok {
                            self.inner.poison_connection().await;
                            return Err(Error::UnexpectedResponse(format!(
                                "{operation} completed before the server accepted all literals"
                            )));
                        }
                        self.inner.observe_command_result(operation, &result);
                        if result.server_closed() {
                            self.inner.poison_connection().await;
                        }
                        return Ok(result);
                    }
                    Response::Tagged {
                        tag: response_tag, ..
                    } => {
                        self.inner.poison_connection().await;
                        return Err(Error::Protocol(format!(
                            "received tagged response for '{response_tag}' while waiting for {operation} tag '{tag}'"
                        )));
                    }
                }
            }

            self.inner
                .write_command_fragment(None, &bytes[literal.clone()], false)
                .await?;
            position = literal.end;
        }

        self.inner
            .write_command_fragment(None, &bytes[position..], true)
            .await?;
        let result = self
            .inner
            .finish_command_result(&tag, responses, false)
            .await?;
        self.inner.observe_command_result(operation, &result);
        Ok(result)
    }

    /// Execute a raw command argument string. The client adds the tag and CRLF.
    /// This is the low-level escape hatch beneath the high-level methods.
    ///
    /// Raw commands have no mechanism-specific continuation handler. If a
    /// server unexpectedly requests continuation data, the client poisons and
    /// closes the write side of the connection rather than allowing later
    /// commands to be interpreted as continuation data.
    ///
    /// Untagged BYE is fatal outside LOGOUT and poisons the connection
    /// immediately. During LOGOUT it is retained in the result metadata before
    /// the connection is poisoned. Tagged PREAUTH and BYE are outside the IMAP
    /// response grammar (rather than extension data) and are rejected as
    /// protocol errors by the parser.
    pub async fn execute(&mut self, command_args: &str) -> Result<CommandResult> {
        if command_args.trim().is_empty() {
            return Err(Error::InvalidInput(
                "command arguments must not be empty".into(),
            ));
        }
        if command_args
            .bytes()
            .any(|byte| matches!(byte, b'\r' | b'\n'))
        {
            return Err(Error::InvalidInput(
                "command arguments must not contain CR or LF".into(),
            ));
        }
        if self.inner.idle_tag.is_some() {
            return Err(Error::Protocol(
                "cannot execute another command while IDLE is active".into(),
            ));
        }

        let command_timeout = self.inner.command_timeout;
        match command_timeout {
            Some(duration) => match tokio_timeout(duration, self.execute_inner(command_args)).await
            {
                Ok(result) => result,
                Err(_) => {
                    self.inner.poison_after_timeout();
                    Err(Error::Timeout(
                        "IMAP command timed out; the connection is no longer usable".into(),
                    ))
                }
            },
            None => self.execute_inner(command_args).await,
        }
    }

    async fn execute_inner(&mut self, command_args: &str) -> Result<CommandResult> {
        let tag = self.inner.next_tag();
        self.inner.write_command(&tag, command_args).await?;
        let allow_bye_completion = command_args
            .split_ascii_whitespace()
            .next()
            .is_some_and(|command| command.eq_ignore_ascii_case("LOGOUT"));
        let result = self
            .inner
            .collect_command_result(&tag, allow_bye_completion)
            .await?;
        self.inner.observe_command_result(command_args, &result);
        Ok(result)
    }

    async fn execute_unit_detailed(&mut self, command_args: &str) -> Result<OperationResult<()>> {
        let result = self.execute_checked(command_args, false).await?;
        Ok(OperationResult::new((), result))
    }

    async fn execute_checked(
        &mut self,
        command_args: &str,
        authentication: bool,
    ) -> Result<CommandResult> {
        let result = self.execute(command_args).await?;
        ensure_success(result, authentication)
    }
}

async fn with_connect_timeout<T>(
    connect_timeout: Option<Duration>,
    operation: String,
    future: impl Future<Output = Result<T>>,
) -> Result<T> {
    let Some(duration) = connect_timeout else {
        return future.await;
    };

    match tokio_timeout(duration, future).await {
        Ok(result) => result,
        Err(_) => Err(Error::Timeout(format!("{operation} timed out"))),
    }
}

fn ensure_success(result: CommandResult, authentication: bool) -> Result<CommandResult> {
    match result.status {
        Status::Ok => Ok(result),
        Status::No if authentication => Err(Error::AuthenticationFailed(result.text)),
        status => Err(Error::CommandFailed {
            status: status.as_str().to_owned(),
            text: result.text,
            response_code: result.code,
        }),
    }
}

fn native_tls_connector() -> Result<TlsConnector> {
    let native_certs = rustls_native_certs::load_native_certs();
    let mut roots = RootCertStore::empty();
    let (valid, _) = roots.add_parsable_certificates(native_certs.certs);
    if valid == 0 {
        return Err(Error::Tls(
            "no valid certificates found in the platform certificate store".into(),
        ));
    }

    let config = RustlsClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

fn tls_server_name(host: &str) -> Result<ServerName<'static>> {
    ServerName::try_from(host.to_owned())
        .map_err(|_| Error::InvalidInput(format!("'{host}' is not a valid TLS server name")))
}

fn capabilities_from_result(result: &CommandResult) -> Option<Vec<String>> {
    for response in &result.responses {
        match response {
            UntaggedResponse::Capability(capabilities) => return Some(capabilities.clone()),
            UntaggedResponse::Status {
                code: Some(ResponseCode::Capability(capabilities)),
                ..
            } => return Some(capabilities.clone()),
            _ => {}
        }
    }

    match &result.code {
        Some(ResponseCode::Capability(capabilities)) => Some(capabilities.clone()),
        _ => None,
    }
}

fn quota_responses_from_result(result: &CommandResult) -> Vec<Quota> {
    result
        .responses
        .iter()
        .filter_map(|response| match response {
            UntaggedResponse::Quota(quota) => Some(quota.clone()),
            _ => None,
        })
        .collect()
}

fn mailbox_status_from_result(result: &CommandResult) -> MailboxStatus {
    let mut status = MailboxStatus::default();

    for response in &result.responses {
        match response {
            UntaggedResponse::Exists(messages) => status.messages = Some(*messages),
            UntaggedResponse::Recent(recent) => status.recent = Some(*recent),
            UntaggedResponse::MailboxStatus(mailbox_status) => {
                merge_mailbox_status(&mut status, mailbox_status);
            }
            UntaggedResponse::Status {
                code: Some(code), ..
            } => {
                apply_mailbox_response_code(&mut status, code);
            }
            _ => {}
        }
    }

    if let Some(code) = &result.code {
        apply_mailbox_response_code(&mut status, code);
    }

    status
}

fn merge_mailbox_status(target: &mut MailboxStatus, source: &MailboxStatus) {
    if source.messages.is_some() {
        target.messages = source.messages;
    }
    if source.recent.is_some() {
        target.recent = source.recent;
    }
    if source.uid_next.is_some() {
        target.uid_next = source.uid_next;
    }
    if source.uid_validity.is_some() {
        target.uid_validity = source.uid_validity;
    }
    if source.unseen.is_some() {
        target.unseen = source.unseen;
    }
    if source.deleted.is_some() {
        target.deleted = source.deleted;
    }
    if source.deleted_storage.is_some() {
        target.deleted_storage = source.deleted_storage;
    }
    if source.size.is_some() {
        target.size = source.size;
    }
    if source.highest_modseq.is_some() {
        target.highest_modseq = source.highest_modseq;
    }
    if source.modseq_supported.is_some() {
        target.modseq_supported = source.modseq_supported;
    }
}

fn apply_mailbox_response_code(status: &mut MailboxStatus, code: &ResponseCode) {
    match code {
        ResponseCode::UidNext(value) => status.uid_next = Some(*value),
        ResponseCode::UidValidity(value) => {
            if status
                .uid_validity
                .is_some_and(|existing| existing != *value)
            {
                // RFC 7162 requires clients to discard cached mod-sequences when
                // UIDVALIDITY changes because the values are not comparable.
                // Do not erase other codes from the same fresh SELECT result:
                // the RFC explicitly permits any untagged response ordering.
                status.highest_modseq = None;
                status.modseq_supported = None;
            }
            status.uid_validity = Some(*value);
        }
        ResponseCode::Unseen(value) => status.unseen = Some(*value),
        ResponseCode::HighestModSeq(value) => {
            status.highest_modseq = Some(*value);
            status.modseq_supported = Some(true);
        }
        ResponseCode::NoModSeq => status.modseq_supported = Some(false),
        _ => {}
    }
}

fn untagged_bye_text(response: &UntaggedResponse) -> Option<&str> {
    match response {
        UntaggedResponse::Status {
            status: Status::Bye,
            text,
            ..
        } => Some(text),
        _ => None,
    }
}

fn is_untagged_bye(response: &UntaggedResponse) -> bool {
    untagged_bye_text(response).is_some()
}

fn search_response_from_result(
    result: &CommandResult,
    uid_search: bool,
) -> Result<Option<SearchResponse>> {
    let mut search_response = None;

    for response in &result.responses {
        match response {
            UntaggedResponse::Search(found) => {
                if search_response.is_none() {
                    search_response = Some(SearchResponse::Legacy(found.clone()));
                }
            }
            UntaggedResponse::ESearch(esearch) => {
                if uid_search && !esearch.uid {
                    return Err(Error::UnexpectedResponse(
                        "UID SEARCH completed with an ESEARCH response lacking UID semantics"
                            .into(),
                    ));
                }
                if !uid_search && esearch.uid {
                    return Err(Error::UnexpectedResponse(
                        "SEARCH completed with a UID-marked ESEARCH response".into(),
                    ));
                }
                if search_response.is_none() {
                    search_response = Some(SearchResponse::ESearch(esearch.clone()));
                }
            }
            _ => {}
        }
    }

    Ok(search_response)
}

fn search_numbers_from_result(
    result: &CommandResult,
    uid_search: bool,
    max_expanded_results: usize,
) -> Result<Vec<u32>> {
    let Some(response) = search_response_from_result(result, uid_search)? else {
        return Ok(Vec::new());
    };

    match response {
        SearchResponse::Legacy(search) => Ok(search.numbers),
        SearchResponse::ESearch(esearch) => {
            let Some(sequence_set) = esearch.all else {
                return Ok(Vec::new());
            };
            if sequence_set.contains_star() {
                return Err(Error::UnexpectedResponse(
                    "ESEARCH ALL contains '*', which the vector search API cannot represent; use the compact-preserving search_response API".into(),
                ));
            }
            sequence_set
                .expand_bounded(max_expanded_results)
                .map_err(|error| match error {
                    Error::InvalidInput(message) => Error::UnexpectedResponse(format!(
                        "ESEARCH ALL cannot be represented by the vector search API: {message}"
                    )),
                    other => other,
                })
        }
    }
}

fn sort_result_from_result(result: &CommandResult) -> Result<SortResult> {
    result
        .responses
        .iter()
        .find_map(|response| match response {
            UntaggedResponse::Sort(sort) => Some(sort.clone()),
            _ => None,
        })
        .ok_or_else(|| Error::UnexpectedResponse("SORT completed without a SORT response".into()))
}

fn thread_branches_from_result(result: &CommandResult) -> Result<Vec<ThreadBranch>> {
    result
        .responses
        .iter()
        .find_map(|response| match response {
            UntaggedResponse::Thread(threads) => Some(threads.clone()),
            _ => None,
        })
        .ok_or_else(|| {
            Error::UnexpectedResponse("THREAD completed without a THREAD response".into())
        })
}

fn fetch_responses_from_result(result: &CommandResult) -> Vec<FetchResponse> {
    result
        .responses
        .iter()
        .filter_map(|response| match response {
            UntaggedResponse::Fetch(fetch) => Some(fetch.clone()),
            _ => None,
        })
        .collect()
}

fn validate_uid_fetch_responses(fetched: &[FetchResponse]) -> Result<()> {
    for response in fetched {
        if !response
            .items
            .iter()
            .any(|item| matches!(item, crate::types::FetchItem::Uid(_)))
        {
            return Err(Error::UnexpectedResponse(format!(
                "UID FETCH response for message sequence number {} omitted its implicit UID item",
                response.sequence_number
            )));
        }
    }
    Ok(())
}
