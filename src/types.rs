use crate::error::{Error, Result};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Tag(pub String);

impl Tag {
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if value.is_empty() || !value.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(Error::InvalidInput(
                "IMAP tags must be non-empty ASCII alphanumeric strings".into(),
            ));
        }
        Ok(Self(value))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Ok,
    No,
    Bad,
    Preauth,
    Bye,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Ok => "OK",
            Status::No => "NO",
            Status::Bad => "BAD",
            Status::Preauth => "PREAUTH",
            Status::Bye => "BYE",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_uppercase().as_str() {
            "OK" => Some(Status::Ok),
            "NO" => Some(Status::No),
            "BAD" => Some(Status::Bad),
            "PREAUTH" => Some(Status::Preauth),
            "BYE" => Some(Status::Bye),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Flag {
    Seen,
    Answered,
    Flagged,
    Deleted,
    Draft,
    Recent,
    Keyword(String),
}

impl Flag {
    pub fn as_imap_str(&self) -> &str {
        match self {
            Flag::Seen => "\\Seen",
            Flag::Answered => "\\Answered",
            Flag::Flagged => "\\Flagged",
            Flag::Deleted => "\\Deleted",
            Flag::Draft => "\\Draft",
            Flag::Recent => "\\Recent",
            Flag::Keyword(value) => value.as_str(),
        }
    }

    pub fn parse(value: &str) -> Self {
        if value.eq_ignore_ascii_case("\\Seen") {
            Flag::Seen
        } else if value.eq_ignore_ascii_case("\\Answered") {
            Flag::Answered
        } else if value.eq_ignore_ascii_case("\\Flagged") {
            Flag::Flagged
        } else if value.eq_ignore_ascii_case("\\Deleted") {
            Flag::Deleted
        } else if value.eq_ignore_ascii_case("\\Draft") {
            Flag::Draft
        } else if value.eq_ignore_ascii_case("\\Recent") {
            Flag::Recent
        } else {
            Flag::Keyword(value.to_owned())
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Nil,
    Atom(String),
    Number(u64),
    Quoted(String),
    /// Content of an ordinary IMAP literal (`{n}`). Ordinary literals use
    /// CHAR8: every non-NUL octet is valid, including non-ASCII octets.
    Literal(Vec<u8>),
    /// Content of an IMAP4rev2 binary literal (`~{n}`). Unlike ordinary
    /// literals, literal8 content is arbitrary binary data and may contain NUL.
    Literal8(Vec<u8>),
    List(Vec<Value>),
}

impl Value {
    pub fn as_atom(&self) -> Option<&str> {
        match self {
            Value::Atom(value) => Some(value),
            _ => None,
        }
    }

    pub fn as_number(&self) -> Option<u64> {
        match self {
            Value::Number(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Literal(value) | Value::Literal8(value) => Some(value),
            Value::Quoted(value) => Some(value.as_bytes()),
            _ => None,
        }
    }

    pub fn is_literal8(&self) -> bool {
        matches!(self, Value::Literal8(_))
    }

    pub fn as_list(&self) -> Option<&[Value]> {
        match self {
            Value::List(value) => Some(value),
            _ => None,
        }
    }

    pub fn as_text(&self) -> Option<&str> {
        match self {
            Value::Atom(value) | Value::Quoted(value) => Some(value),
            _ => None,
        }
    }

    pub fn is_nil(&self) -> bool {
        matches!(self, Value::Nil)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MailboxInfo {
    pub attributes: Vec<String>,
    pub delimiter: Option<char>,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusItem {
    Messages,
    Recent,
    UidNext,
    UidValidity,
    Unseen,
    Deleted,
    Size,
}

impl StatusItem {
    pub fn as_str(self) -> &'static str {
        match self {
            StatusItem::Messages => "MESSAGES",
            StatusItem::Recent => "RECENT",
            StatusItem::UidNext => "UIDNEXT",
            StatusItem::UidValidity => "UIDVALIDITY",
            StatusItem::Unseen => "UNSEEN",
            StatusItem::Deleted => "DELETED",
            StatusItem::Size => "SIZE",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MailboxStatus {
    pub messages: Option<u32>,
    pub recent: Option<u32>,
    pub uid_next: Option<u32>,
    pub uid_validity: Option<u32>,
    pub unseen: Option<u32>,
    pub deleted: Option<u32>,
    pub size: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResponseCode {
    Alert,
    BadCharset,
    Capability(Vec<String>),
    Parse,
    PermanentFlags(Vec<Flag>),
    ReadOnly,
    ReadWrite,
    TryCreate,
    UidNext(u32),
    UidValidity(u32),
    Unseen(u32),
    AppendUid {
        uid_validity: u32,
        uid: u32,
    },
    CopyUid {
        uid_validity: u32,
        source_uids: String,
        destination_uids: String,
    },
    UidNotSticky,
    Closed,
    HighestModSeq(u64),
    NoModSeq,
    Modified(String),
    Other {
        atom: String,
        data: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ESearch {
    pub tag: Option<String>,
    pub uid: bool,
    pub min: Option<u32>,
    pub max: Option<u32>,
    /// Expanded members of the ESEARCH `ALL` sequence-set.
    ///
    /// The wire representation is a compact sequence-set, but this legacy
    /// public field stores individual numbers because the client API currently
    /// consumes it as a `Vec<u32>`. A `Vec<u32>` also cannot represent the
    /// wildcard endpoint `*`. The parser therefore expands only bounded
    /// sequence sets and rejects sets too large to materialize safely.
    /// Representing `ALL` compactly requires a coordinated client API change.
    pub all: Vec<u32>,
    pub count: Option<u32>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FetchResponse {
    pub sequence_number: u32,
    pub items: Vec<FetchItem>,
}

/// A partial-range marker attached to a FETCH `BODY[...]` or `BINARY[...]`
/// item. The origin is zero-based. The length is present when the wire form
/// uses `<origin.length>` rather than only `<origin>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FetchPartial {
    pub origin: u64,
    pub length: Option<u64>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum FetchItem {
    Uid(u32),
    Flags(Vec<Flag>),
    InternalDate(String),
    Size(u64),
    Envelope(Value),
    BodyStructure(Value),
    Body {
        section: Option<String>,
        data: Option<Vec<u8>>,
    },
    Binary {
        section: Option<String>,
        data: Option<Vec<u8>>,
    },
    /// A FETCH item accompanied by a partial-range marker. The nested item is
    /// normally `Body` or `Binary`; full (non-partial) data is never wrapped.
    Partial {
        item: Box<FetchItem>,
        partial: FetchPartial,
    },
    ModSeq(u64),
    Raw {
        name: String,
        value: Value,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequenceSet(String);

impl SequenceSet {
    pub fn parse(input: &str) -> Result<Self> {
        crate::command::validate_sequence_set(input)?;
        Ok(Self(input.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<&str> for SequenceSet {
    type Error = Error;

    fn try_from(value: &str) -> Result<Self> {
        Self::parse(value)
    }
}
