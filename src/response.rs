use crate::types::{
    ESearch, FetchResponse, Flag, LegacySearch, MailboxInfo, MailboxStatus, NamespaceResponse,
    ResponseCode, Status, Value, Vanished,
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
    List(MailboxInfo),
    Lsub(MailboxInfo),
    Namespace(NamespaceResponse),
    MailboxStatus(MailboxStatus),
    Flags(Vec<Flag>),
    Exists(u32),
    Recent(u32),
    Expunge(u32),
    Fetch(FetchResponse),
    Search(LegacySearch),
    ESearch(ESearch),
    Vanished(Vanished),
    Other {
        name: String,
        data: Option<Value>,
        raw: String,
    },
}
