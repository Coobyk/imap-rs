use crate::error::Result;
use crate::response::UntaggedResponse;
use crate::types::{
    FetchResponse, MailboxInfo, MailboxStatus, ResponseCode, SequenceSet, Status, StatusItem,
};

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

struct InnerClient;

impl Client {
    pub async fn connect_tls(host: &str, port: u16) -> Result<Self> {
        let _ = (host, port);
        todo!("implemented by the client/transport workstream")
    }

    pub async fn connect_starttls(host: &str, port: u16) -> Result<Self> {
        let _ = (host, port);
        todo!("implemented by the client/transport workstream")
    }

    /// Connect without TLS. This is intentionally explicit and should normally
    /// be used only for local test servers.
    pub async fn connect_plaintext(host: &str, port: u16) -> Result<Self> {
        let _ = (host, port);
        todo!("implemented by the client/transport workstream")
    }

    pub async fn capability(&mut self) -> Result<Vec<String>> {
        todo!("implemented by the client/transport workstream")
    }

    pub async fn login(&mut self, username: &str, password: &str) -> Result<()> {
        let _ = (username, password);
        todo!("implemented by the client/transport workstream")
    }

    pub async fn authenticate_plain(
        &mut self,
        authzid: Option<&str>,
        authcid: &str,
        password: &str,
    ) -> Result<()> {
        let _ = (authzid, authcid, password);
        todo!("implemented by the client/transport workstream")
    }

    pub async fn authenticate_oauthbearer(&mut self, user: &str, access_token: &str) -> Result<()> {
        let _ = (user, access_token);
        todo!("implemented by the client/transport workstream")
    }

    pub async fn authenticate_xoauth2(&mut self, user: &str, access_token: &str) -> Result<()> {
        let _ = (user, access_token);
        todo!("implemented by the client/transport workstream")
    }

    pub async fn select(&mut self, mailbox: &str) -> Result<MailboxStatus> {
        let _ = mailbox;
        todo!("implemented by the client/transport workstream")
    }

    pub async fn examine(&mut self, mailbox: &str) -> Result<MailboxStatus> {
        let _ = mailbox;
        todo!("implemented by the client/transport workstream")
    }

    pub async fn list(&mut self, reference: &str, pattern: &str) -> Result<Vec<MailboxInfo>> {
        let _ = (reference, pattern);
        todo!("implemented by the client/transport workstream")
    }

    pub async fn status(&mut self, mailbox: &str, items: &[StatusItem]) -> Result<MailboxStatus> {
        let _ = (mailbox, items);
        todo!("implemented by the client/transport workstream")
    }

    pub async fn search(&mut self, criteria: &str) -> Result<Vec<u32>> {
        let _ = criteria;
        todo!("implemented by the client/transport workstream")
    }

    pub async fn uid_search(&mut self, criteria: &str) -> Result<Vec<u32>> {
        let _ = criteria;
        todo!("implemented by the client/transport workstream")
    }

    pub async fn fetch(&mut self, sequence: &SequenceSet, items: &str) -> Result<Vec<FetchResponse>> {
        let _ = (sequence, items);
        todo!("implemented by the client/transport workstream")
    }

    pub async fn uid_fetch(
        &mut self,
        sequence: &SequenceSet,
        items: &str,
    ) -> Result<Vec<FetchResponse>> {
        let _ = (sequence, items);
        todo!("implemented by the client/transport workstream")
    }

    pub async fn copy(&mut self, sequence: &SequenceSet, mailbox: &str) -> Result<()> {
        let _ = (sequence, mailbox);
        todo!("implemented by the client/transport workstream")
    }

    pub async fn move_messages(&mut self, sequence: &SequenceSet, mailbox: &str) -> Result<()> {
        let _ = (sequence, mailbox);
        todo!("implemented by the client/transport workstream")
    }

    pub async fn idle_start(&mut self) -> Result<()> {
        todo!("implemented by the client/transport workstream")
    }

    pub async fn idle_next(&mut self) -> Result<UntaggedResponse> {
        todo!("implemented by the client/transport workstream")
    }

    pub async fn idle_stop(&mut self) -> Result<()> {
        todo!("implemented by the client/transport workstream")
    }

    pub async fn noop(&mut self) -> Result<()> {
        todo!("implemented by the client/transport workstream")
    }

    pub async fn logout(&mut self) -> Result<()> {
        todo!("implemented by the client/transport workstream")
    }

    /// Execute a raw command argument string. The client adds the tag and CRLF.
    /// This is the low-level escape hatch beneath the high-level methods.
    pub async fn execute(&mut self, command_args: &str) -> Result<CommandResult> {
        let _ = command_args;
        todo!("implemented by the client/transport workstream")
    }

    #[cfg(test)]
    pub(crate) fn new_for_test() -> Self {
        Self {
            inner: InnerClient,
        }
    }
}
