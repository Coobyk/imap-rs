use crate::types::{
    ESearch, FetchResponse, Flag, IdParameters, LegacySearch, MailboxInfo, MailboxStatus,
    NamespaceResponse, Quota, QuotaRoot, ResponseCode, SortResult, Status, ThreadBranch, Value,
    Vanished,
};

#[derive(Debug, Clone, PartialEq)]
pub enum Response {
    Tagged {
        tag: String,
        status: Status,
        code: Option<ResponseCode>,
        text: String,
    },
    Untagged(UntaggedResponse),
    Continuation {
        text: String,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub enum UntaggedResponse {
    Status {
        status: Status,
        code: Option<ResponseCode>,
        text: String,
    },
    Capability(Vec<String>),
    Enabled(Vec<String>),
    Id(IdParameters),
    List(MailboxInfo),
    Lsub(MailboxInfo),
    Namespace(NamespaceResponse),
    MailboxStatus(MailboxStatus),
    Quota(Quota),
    QuotaRoot(QuotaRoot),
    Flags(Vec<Flag>),
    Exists(u32),
    Recent(u32),
    Expunge(u32),
    Fetch(FetchResponse),
    Search(LegacySearch),
    ESearch(ESearch),
    /// SORT result numbers. They are sequence numbers for SORT and UIDs for
    /// UID SORT; the command context is needed to interpret them.
    Sort(SortResult),
    /// THREAD branches. Their numbers are sequence numbers for THREAD and
    /// UIDs for UID THREAD; the command context is needed to interpret them.
    Thread(Vec<ThreadBranch>),
    Vanished(Vanished),
    Other {
        name: String,
        data: Option<Value>,
        raw: String,
    },
}
