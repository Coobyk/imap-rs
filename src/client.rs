use crate::error::{Error, Result};
use crate::response::{Response, UntaggedResponse};
use crate::transport::{BoxedStream, BufferedStream, read_logical_response};
use crate::types::{
    FetchResponse, MailboxInfo, MailboxStatus, ResponseCode, SequenceSet, Status, StatusItem, Value,
};
use std::collections::VecDeque;
use std::sync::Arc;
use tokio::io::{AsyncWriteExt, BufStream};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

#[derive(Debug, Clone, PartialEq)]
pub struct CommandResult {
    pub status: Status,
    pub code: Option<ResponseCode>,
    pub text: String,
    pub responses: Vec<UntaggedResponse>,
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
            poisoned: false,
        }
    }

    fn next_tag(&mut self) -> String {
        self.tag_counter = self.tag_counter.wrapping_add(1);
        format!("A{:06}", self.tag_counter)
    }

    fn ensure_writable(&self) -> Result<()> {
        if self.poisoned {
            Err(Error::Protocol(
                "connection protocol state is unusable after a synchronization failure".into(),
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

    async fn write_done(&mut self) -> Result<()> {
        self.write_bytes(b"DONE\r\n").await
    }

    async fn write_response_line(&mut self, response: &str) -> Result<()> {
        let mut line = String::with_capacity(response.len() + 2);
        line.push_str(response);
        line.push_str("\r\n");
        self.write_bytes(line.as_bytes()).await
    }

    async fn poison_connection(&mut self) {
        self.poisoned = true;
        let _ = self.stream.shutdown().await;
    }

    async fn read_response(&mut self) -> Result<Response> {
        let raw = match read_logical_response(&mut self.stream).await {
            Ok(raw) => raw,
            Err(error) => {
                self.poisoned = true;
                return Err(error);
            }
        };
        match crate::parser::parse_response(&raw) {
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
    ) -> Result<CommandResult> {
        loop {
            match self.read_response().await? {
                Response::Untagged(response) => responses.push(response),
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
                    if result.status == Status::Ok {
                        self.record_capabilities_from_result(&result);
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
                Response::Untagged(_) => {}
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

    async fn collect_command_result(&mut self, expected_tag: &str) -> Result<CommandResult> {
        let responses = self.pending_untagged.drain(..).collect();
        self.finish_command_result(expected_tag, responses).await
    }
}

impl Client {
    pub async fn connect_tls(host: &str, port: u16) -> Result<Self> {
        let connector = native_tls_connector()?;
        let server_name = tls_server_name(host)?;
        let tcp = TcpStream::connect((host, port)).await?;
        let tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|error| Error::Tls(error.to_string()))?;
        Self::from_stream_with_greeting_security(Box::new(tls), true).await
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
        let tcp = TcpStream::connect((host, port)).await?;
        let mut client = Self::from_stream(Box::new(tcp));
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
        let mut client = Self { inner };
        client.capability().await?;
        Ok(client)
    }

    /// Connect without TLS. This is intentionally explicit and should normally
    /// be used only for local test servers.
    pub async fn connect_plaintext(host: &str, port: u16) -> Result<Self> {
        let tcp = TcpStream::connect((host, port)).await?;
        Self::from_stream_with_greeting_security(Box::new(tcp), false).await
    }

    #[doc(hidden)]
    pub fn from_stream(stream: BoxedStream) -> Self {
        Self {
            inner: InnerClient::new(stream),
        }
    }

    #[doc(hidden)]
    pub async fn from_stream_with_greeting(stream: BoxedStream) -> Result<Self> {
        Self::from_stream_with_greeting_security(stream, false).await
    }

    async fn from_stream_with_greeting_security(stream: BoxedStream, tls: bool) -> Result<Self> {
        let mut client = Self {
            inner: InnerClient::with_transport_security(stream, tls),
        };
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

    pub async fn capability(&mut self) -> Result<Vec<String>> {
        let result = self.execute_checked("CAPABILITY", false).await?;
        capabilities_from_result(&result).ok_or_else(|| {
            Error::UnexpectedResponse("CAPABILITY completed without a capability response".into())
        })
    }

    pub async fn enable(&mut self, capabilities: &[&str]) -> Result<Vec<String>> {
        let args = crate::command::enable(capabilities)?;
        let result = self.execute_checked(&args, false).await?;
        let mut enabled = Vec::new();
        let mut saw_enabled = false;

        for response in result.responses {
            if let UntaggedResponse::Enabled(capabilities) = response {
                saw_enabled = true;
                enabled.extend(capabilities);
            }
        }

        if saw_enabled {
            self.inner.capability_snapshot.note_enabled(&enabled);
            Ok(enabled)
        } else {
            Err(Error::UnexpectedResponse(
                "ENABLE completed without an ENABLED response".into(),
            ))
        }
    }

    pub async fn enable_imap4rev2(&mut self) -> Result<bool> {
        let enabled = self.enable(&["IMAP4rev2"]).await?;
        Ok(enabled
            .iter()
            .any(|capability| capability.eq_ignore_ascii_case("IMAP4rev2")))
    }

    pub async fn login(&mut self, username: &str, password: &str) -> Result<()> {
        if self.inner.preauthenticated {
            return Err(Error::Protocol(
                "LOGIN is not valid after a PREAUTH greeting".into(),
            ));
        }
        let args = crate::command::login(username, password)?;
        self.execute_checked(&args, true).await?;
        Ok(())
    }

    pub async fn authenticate_plain(
        &mut self,
        authzid: Option<&str>,
        authcid: &str,
        password: &str,
    ) -> Result<()> {
        let initial = crate::auth::plain_sasl_initial_response(authzid, authcid, password)?;
        self.authenticate_sasl("PLAIN", initial).await
    }

    pub async fn authenticate_oauthbearer(&mut self, user: &str, access_token: &str) -> Result<()> {
        let initial = crate::auth::oauthbearer_initial_response(user, access_token)?;
        self.authenticate_sasl("OAUTHBEARER", initial).await
    }

    pub async fn authenticate_xoauth2(&mut self, user: &str, access_token: &str) -> Result<()> {
        let initial = crate::auth::xoauth2_initial_response(user, access_token)?;
        self.authenticate_sasl("XOAUTH2", initial).await
    }

    pub async fn select(&mut self, mailbox: &str) -> Result<MailboxStatus> {
        let args = crate::command::select(mailbox)?;
        let result = self.execute_checked(&args, false).await?;
        Ok(mailbox_status_from_result(&result))
    }

    pub async fn examine(&mut self, mailbox: &str) -> Result<MailboxStatus> {
        let args = crate::command::examine(mailbox)?;
        let result = self.execute_checked(&args, false).await?;
        Ok(mailbox_status_from_result(&result))
    }

    pub async fn create(&mut self, mailbox: &str) -> Result<()> {
        let args = crate::command::create(mailbox)?;
        self.execute_checked(&args, false).await?;
        Ok(())
    }

    pub async fn delete(&mut self, mailbox: &str) -> Result<()> {
        let args = crate::command::delete(mailbox)?;
        self.execute_checked(&args, false).await?;
        Ok(())
    }

    pub async fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        let args = crate::command::rename(from, to)?;
        self.execute_checked(&args, false).await?;
        Ok(())
    }

    pub async fn subscribe(&mut self, mailbox: &str) -> Result<()> {
        let args = crate::command::subscribe(mailbox)?;
        self.execute_checked(&args, false).await?;
        Ok(())
    }

    pub async fn unsubscribe(&mut self, mailbox: &str) -> Result<()> {
        let args = crate::command::unsubscribe(mailbox)?;
        self.execute_checked(&args, false).await?;
        Ok(())
    }

    pub async fn list(&mut self, reference: &str, pattern: &str) -> Result<Vec<MailboxInfo>> {
        let args = crate::command::list(reference, pattern)?;
        let result = self.execute_checked(&args, false).await?;
        Ok(result
            .responses
            .into_iter()
            .filter_map(|response| match response {
                UntaggedResponse::List(info) => Some(info),
                _ => None,
            })
            .collect())
    }

    pub async fn namespace(&mut self) -> Result<Value> {
        let args = crate::command::namespace();
        let result = self.execute_checked(&args, false).await?;
        result
            .responses
            .into_iter()
            .find_map(|response| match response {
                UntaggedResponse::Namespace(value) => Some(value),
                _ => None,
            })
            .ok_or_else(|| {
                Error::UnexpectedResponse("NAMESPACE completed without a namespace response".into())
            })
    }

    pub async fn status(&mut self, mailbox: &str, items: &[StatusItem]) -> Result<MailboxStatus> {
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
            Ok(status)
        } else {
            Err(Error::UnexpectedResponse(
                "STATUS completed without a mailbox status response".into(),
            ))
        }
    }

    pub async fn close(&mut self) -> Result<()> {
        let args = crate::command::close();
        self.execute_checked(&args, false).await?;
        Ok(())
    }

    pub async fn unselect(&mut self) -> Result<()> {
        let args = crate::command::unselect();
        self.execute_checked(&args, false).await?;
        Ok(())
    }

    pub async fn expunge(&mut self) -> Result<Vec<u32>> {
        let args = crate::command::expunge();
        let result = self.execute_checked(&args, false).await?;
        Ok(expunge_numbers_from_result(result))
    }

    pub async fn uid_expunge(&mut self, sequence: &SequenceSet) -> Result<Vec<u32>> {
        let args = crate::command::uid_expunge(sequence)?;
        let result = self.execute_checked(&args, false).await?;
        Ok(expunge_numbers_from_result(result))
    }

    pub async fn search(&mut self, criteria: &str) -> Result<Vec<u32>> {
        let args = crate::command::search(criteria)?;
        let result = self.execute_checked(&args, false).await?;
        Ok(search_numbers_from_result(&result))
    }

    pub async fn uid_search(&mut self, criteria: &str) -> Result<Vec<u32>> {
        let args = crate::command::uid_search(criteria)?;
        let result = self.execute_checked(&args, false).await?;
        Ok(search_numbers_from_result(&result))
    }

    pub async fn fetch(
        &mut self,
        sequence: &SequenceSet,
        items: &str,
    ) -> Result<Vec<FetchResponse>> {
        let args = crate::command::fetch(sequence, items)?;
        let result = self.execute_checked(&args, false).await?;
        Ok(fetch_responses_from_result(result))
    }

    pub async fn uid_fetch(
        &mut self,
        sequence: &SequenceSet,
        items: &str,
    ) -> Result<Vec<FetchResponse>> {
        let args = crate::command::uid_fetch(sequence, items)?;
        let result = self.execute_checked(&args, false).await?;
        Ok(fetch_responses_from_result(result))
    }

    pub async fn store(
        &mut self,
        sequence: &SequenceSet,
        operation: &str,
        flags: &[&str],
    ) -> Result<Vec<FetchResponse>> {
        let args = crate::command::store(sequence, operation, flags)?;
        let result = self.execute_checked(&args, false).await?;
        Ok(fetch_responses_from_result(result))
    }

    pub async fn uid_store(
        &mut self,
        sequence: &SequenceSet,
        operation: &str,
        flags: &[&str],
    ) -> Result<Vec<FetchResponse>> {
        let args = crate::command::uid_store(sequence, operation, flags)?;
        let result = self.execute_checked(&args, false).await?;
        Ok(fetch_responses_from_result(result))
    }

    pub async fn append(
        &mut self,
        mailbox: &str,
        flags: &[&str],
        internal_date: Option<&str>,
        message: &[u8],
    ) -> Result<()> {
        let args =
            crate::command::append_prefix(mailbox, flags, internal_date, message.len(), false)?;
        if self.inner.idle_tag.is_some() {
            return Err(Error::Protocol(
                "cannot execute another command while IDLE is active".into(),
            ));
        }

        let tag = self.inner.next_tag();
        self.inner.write_command(&tag, &args).await?;
        let mut responses: Vec<UntaggedResponse> = self.inner.pending_untagged.drain(..).collect();

        loop {
            match self.inner.read_response().await? {
                Response::Untagged(response) => responses.push(response),
                Response::Continuation { .. } => {
                    if let Err(error) = self.inner.stream.write_all(message).await {
                        self.inner.poisoned = true;
                        return Err(error.into());
                    }
                    if let Err(error) = self.inner.stream.write_all(b"\r\n").await {
                        self.inner.poisoned = true;
                        return Err(error.into());
                    }
                    if let Err(error) = self.inner.stream.flush().await {
                        self.inner.poisoned = true;
                        return Err(error.into());
                    }
                    let result = self.inner.finish_command_result(&tag, responses).await?;
                    ensure_success(result, false)?;
                    return Ok(());
                }
                Response::Tagged {
                    tag: response_tag,
                    status,
                    text,
                    ..
                } if response_tag == tag => {
                    return match status {
                        Status::No | Status::Bad => Err(Error::CommandFailed {
                            status: status.as_str().to_owned(),
                            text,
                        }),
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

    pub async fn copy(&mut self, sequence: &SequenceSet, mailbox: &str) -> Result<()> {
        let args = crate::command::copy(sequence, mailbox)?;
        self.execute_checked(&args, false).await?;
        Ok(())
    }

    pub async fn uid_copy(&mut self, sequence: &SequenceSet, mailbox: &str) -> Result<()> {
        let args = crate::command::uid_copy(sequence, mailbox)?;
        self.execute_checked(&args, false).await?;
        Ok(())
    }

    pub async fn move_messages(&mut self, sequence: &SequenceSet, mailbox: &str) -> Result<()> {
        let args = crate::command::move_messages(sequence, mailbox)?;
        self.execute_checked(&args, false).await?;
        Ok(())
    }

    pub async fn uid_move(&mut self, sequence: &SequenceSet, mailbox: &str) -> Result<()> {
        let args = crate::command::uid_move(sequence, mailbox)?;
        self.execute_checked(&args, false).await?;
        Ok(())
    }

    pub async fn idle_start(&mut self) -> Result<()> {
        if self.inner.idle_tag.is_some() {
            return Err(Error::Protocol("IDLE is already active".into()));
        }

        let tag = self.inner.next_tag();
        self.inner.write_command(&tag, "IDLE").await?;

        loop {
            match self.inner.read_response().await? {
                Response::Continuation { .. } => {
                    self.inner.idle_tag = Some(tag);
                    return Ok(());
                }
                Response::Untagged(response) => {
                    self.inner.pending_untagged.push_back(response);
                }
                Response::Tagged {
                    tag: response_tag,
                    status,
                    text,
                    ..
                } if response_tag == tag => {
                    return match status {
                        Status::No | Status::Bad => Err(Error::CommandFailed {
                            status: status.as_str().to_owned(),
                            text,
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
        let Some(tag) = self.inner.idle_tag.clone() else {
            return Err(Error::Protocol("IDLE is not active".into()));
        };

        if let Some(response) = self.inner.pending_untagged.pop_front() {
            return Ok(response);
        }

        match self.inner.read_response().await? {
            Response::Untagged(response) => Ok(response),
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
        let Some(tag) = self.inner.idle_tag.take() else {
            return Err(Error::Protocol("IDLE is not active".into()));
        };

        self.inner.write_done().await?;

        loop {
            match self.inner.read_response().await? {
                Response::Untagged(response) => {
                    self.inner.pending_untagged.push_back(response);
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
                    text,
                    ..
                } if response_tag == tag => {
                    return match status {
                        Status::Ok => Ok(()),
                        Status::No | Status::Bad => Err(Error::CommandFailed {
                            status: status.as_str().to_owned(),
                            text,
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
        self.execute_checked("NOOP", false).await?;
        Ok(())
    }

    pub async fn logout(&mut self) -> Result<()> {
        self.execute_checked("LOGOUT", false).await?;
        Ok(())
    }

    async fn authenticate_sasl(&mut self, mechanism: &str, initial_response: String) -> Result<()> {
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
        self.execute_authenticate(&args, mechanism, &initial_response, use_initial_response)
            .await
    }

    async fn execute_authenticate(
        &mut self,
        command_args: &str,
        mechanism: &str,
        initial_response: &str,
        initial_response_sent_inline: bool,
    ) -> Result<()> {
        self.inner.ensure_writable()?;
        let tag = self.inner.next_tag();
        self.inner.write_command(&tag, command_args).await?;

        let mut responses: Vec<UntaggedResponse> = self.inner.pending_untagged.drain(..).collect();
        let mut must_send_initial = !initial_response_sent_inline;

        loop {
            match self.inner.read_response().await? {
                Response::Untagged(response) => responses.push(response),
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
                    ensure_success(result, true)?;
                    return Ok(());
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

    /// Execute a raw command argument string. The client adds the tag and CRLF.
    /// This is the low-level escape hatch beneath the high-level methods.
    ///
    /// Raw commands have no mechanism-specific continuation handler. If a
    /// server unexpectedly requests continuation data, the client poisons and
    /// closes the write side of the connection rather than allowing later
    /// commands to be interpreted as continuation data.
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

        let tag = self.inner.next_tag();
        self.inner.write_command(&tag, command_args).await?;
        self.inner.collect_command_result(&tag).await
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

fn ensure_success(result: CommandResult, authentication: bool) -> Result<CommandResult> {
    match result.status {
        Status::Ok => Ok(result),
        Status::No if authentication => Err(Error::AuthenticationFailed(result.text)),
        status => Err(Error::CommandFailed {
            status: status.as_str().to_owned(),
            text: result.text,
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

    let config = ClientConfig::builder()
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
    if source.size.is_some() {
        target.size = source.size;
    }
}

fn apply_mailbox_response_code(status: &mut MailboxStatus, code: &ResponseCode) {
    match code {
        ResponseCode::UidNext(value) => status.uid_next = Some(*value),
        ResponseCode::UidValidity(value) => status.uid_validity = Some(*value),
        ResponseCode::Unseen(value) => status.unseen = Some(*value),
        _ => {}
    }
}

fn search_numbers_from_result(result: &CommandResult) -> Vec<u32> {
    for response in &result.responses {
        match response {
            UntaggedResponse::Search(numbers) => return numbers.clone(),
            UntaggedResponse::ESearch(esearch) => return esearch.all.clone(),
            _ => {}
        }
    }
    Vec::new()
}

fn expunge_numbers_from_result(result: CommandResult) -> Vec<u32> {
    result
        .responses
        .into_iter()
        .filter_map(|response| match response {
            UntaggedResponse::Expunge(sequence_number) => Some(sequence_number),
            _ => None,
        })
        .collect()
}

fn fetch_responses_from_result(result: CommandResult) -> Vec<FetchResponse> {
    result
        .responses
        .into_iter()
        .filter_map(|response| match response {
            UntaggedResponse::Fetch(fetch) => Some(fetch),
            _ => None,
        })
        .collect()
}
