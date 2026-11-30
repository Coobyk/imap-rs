use crate::error::{Error, Result};
use crate::response::{Response, UntaggedResponse};
use crate::transport::{BoxedStream, BufferedStream, read_logical_response};
use crate::types::{
    FetchResponse, MailboxInfo, MailboxStatus, ResponseCode, SequenceSet, Status, StatusItem,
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

pub struct Client {
    inner: InnerClient,
}

struct InnerClient {
    stream: BufferedStream,
    tag_counter: u64,
    idle_tag: Option<String>,
    pending_untagged: VecDeque<UntaggedResponse>,
}

impl InnerClient {
    fn new(stream: BoxedStream) -> Self {
        Self {
            stream: BufStream::new(stream),
            tag_counter: 0,
            idle_tag: None,
            pending_untagged: VecDeque::new(),
        }
    }

    fn next_tag(&mut self) -> String {
        self.tag_counter = self.tag_counter.wrapping_add(1);
        format!("A{:06}", self.tag_counter)
    }

    async fn write_command(&mut self, tag: &str, command_args: &str) -> Result<()> {
        let mut line = String::with_capacity(tag.len() + command_args.len() + 3);
        line.push_str(tag);
        line.push(' ');
        line.push_str(command_args);
        line.push_str("\r\n");
        self.stream.write_all(line.as_bytes()).await?;
        self.stream.flush().await?;
        Ok(())
    }

    async fn write_done(&mut self) -> Result<()> {
        self.stream.write_all(b"DONE\r\n").await?;
        self.stream.flush().await?;
        Ok(())
    }

    async fn read_response(&mut self) -> Result<Response> {
        let raw = read_logical_response(&mut self.stream).await?;
        crate::parser::parse_response(&raw)
    }

    async fn collect_command_result(&mut self, expected_tag: &str) -> Result<CommandResult> {
        let mut responses: Vec<UntaggedResponse> = self.pending_untagged.drain(..).collect();

        loop {
            match self.read_response().await? {
                Response::Untagged(response) => responses.push(response),
                Response::Continuation { .. } => {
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
                    return Ok(CommandResult {
                        status,
                        code,
                        text,
                        responses,
                    });
                }
                Response::Tagged { tag, .. } => {
                    return Err(Error::Protocol(format!(
                        "received tagged response for '{tag}' while waiting for '{expected_tag}'"
                    )));
                }
            }
        }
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
        Ok(Self::from_stream(Box::new(tls)))
    }

    pub async fn connect_starttls(host: &str, port: u16) -> Result<Self> {
        let tcp = TcpStream::connect((host, port)).await?;
        let mut client = Self::from_stream(Box::new(tcp));
        client.execute_checked("STARTTLS", false).await?;

        let connector = native_tls_connector()?;
        let server_name = tls_server_name(host)?;
        let stream = client.inner.stream.into_inner();
        let tls = connector
            .connect(server_name, stream)
            .await
            .map_err(|error| Error::Tls(error.to_string()))?;
        Ok(Self::from_stream(Box::new(tls)))
    }

    /// Connect without TLS. This is intentionally explicit and should normally
    /// be used only for local test servers.
    pub async fn connect_plaintext(host: &str, port: u16) -> Result<Self> {
        let tcp = TcpStream::connect((host, port)).await?;
        Ok(Self::from_stream(Box::new(tcp)))
    }

    #[doc(hidden)]
    pub fn from_stream(stream: BoxedStream) -> Self {
        Self {
            inner: InnerClient::new(stream),
        }
    }

    pub async fn capability(&mut self) -> Result<Vec<String>> {
        let result = self.execute_checked("CAPABILITY", false).await?;
        capabilities_from_result(&result).ok_or_else(|| {
            Error::UnexpectedResponse("CAPABILITY completed without a capability response".into())
        })
    }

    pub async fn login(&mut self, username: &str, password: &str) -> Result<()> {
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
        let initial = crate::auth::plain_sasl_initial_response(authzid, authcid, password);
        let args = crate::command::authenticate("PLAIN", Some(initial.as_str()))?;
        self.execute_checked(&args, true).await?;
        Ok(())
    }

    pub async fn authenticate_oauthbearer(&mut self, user: &str, access_token: &str) -> Result<()> {
        let initial = crate::auth::oauthbearer_initial_response(user, access_token);
        let args = crate::command::authenticate("OAUTHBEARER", Some(initial.as_str()))?;
        self.execute_checked(&args, true).await?;
        Ok(())
    }

    pub async fn authenticate_xoauth2(&mut self, user: &str, access_token: &str) -> Result<()> {
        let initial = crate::auth::xoauth2_initial_response(user, access_token);
        let args = crate::command::authenticate("XOAUTH2", Some(initial.as_str()))?;
        self.execute_checked(&args, true).await?;
        Ok(())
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

    pub async fn copy(&mut self, sequence: &SequenceSet, mailbox: &str) -> Result<()> {
        let args = crate::command::copy(sequence, mailbox)?;
        self.execute_checked(&args, false).await?;
        Ok(())
    }

    pub async fn move_messages(&mut self, sequence: &SequenceSet, mailbox: &str) -> Result<()> {
        let args = crate::command::move_messages(sequence, mailbox)?;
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
            Response::Continuation { .. } => Err(Error::UnexpectedResponse(
                "received an unexpected continuation response during IDLE".into(),
            )),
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
            } => Err(Error::Protocol(format!(
                "received tagged response for '{response_tag}' while waiting in IDLE tag '{tag}'"
            ))),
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

    /// Execute a raw command argument string. The client adds the tag and CRLF.
    /// This is the low-level escape hatch beneath the high-level methods.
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
