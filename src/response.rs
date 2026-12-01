use crate::types::{
    ESearch, FetchResponse, Flag, MailboxInfo, MailboxStatus, NamespaceResponse, ResponseCode,
    Status, Value,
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
    Namespace(NamespaceResponse),
    MailboxStatus(MailboxStatus),
    Flags(Vec<Flag>),
    Exists(u32),
    Recent(u32),
    Expunge(u32),
    Fetch(FetchResponse),
    Search(Vec<u32>),
    ESearch(ESearch),
    Vanished(String),
    Other {
        name: String,
        data: Option<Value>,
        raw: String,
    },
}
