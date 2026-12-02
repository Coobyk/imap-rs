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

/// Maximum number of field/value pairs permitted in an RFC 2971 ID list.
pub const ID_MAX_FIELDS: usize = 30;
/// Maximum octet length of an RFC 2971 ID field string.
pub const ID_MAX_FIELD_OCTETS: usize = 30;
/// Maximum octet length of an RFC 2971 ID value string.
pub const ID_MAX_VALUE_OCTETS: usize = 1024;

/// One field/value pair in an IMAP ID parameter list.
///
/// IMAP strings are CHAR8 data rather than guaranteed Unicode, so both sides
/// of the pair preserve their exact octets. `value == None` represents the
/// wire value NIL; `Some(Vec::new())` is the distinct empty string. Field and
/// value ordering is significant to serialization even though RFC 2971 permits
/// fields to appear in any order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdField {
    pub name: Vec<u8>,
    pub value: Option<Vec<u8>>,
}

impl IdField {
    /// Construct a pair with a non-NIL value, validating the RFC 2971
    /// per-string limits. Duplicate detection is performed when the pair is
    /// placed in an [`IdParameters`] list.
    pub fn new(name: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) -> Result<Self> {
        let field = Self {
            name: name.into(),
            value: Some(value.into()),
        };
        validate_id_field(&field).map_err(Error::InvalidInput)?;
        Ok(field)
    }

    /// Construct a pair whose value is NIL, validating the field string.
    pub fn nil_value(name: impl Into<Vec<u8>>) -> Result<Self> {
        let field = Self {
            name: name.into(),
            value: None,
        };
        validate_id_field(&field).map_err(Error::InvalidInput)?;
        Ok(field)
    }
}

/// Client or server identification parameters for the RFC 2971 ID extension.
///
/// `Nil` is the atom NIL and means that no identification information is
/// supplied. `List` is a parenthesized list and may be empty; it is
/// semantically distinct from NIL. RFC 2971 forbids repeating a field name,
/// and field names are compared case-insensitively because ID strings are not
/// case-sensitive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdParameters {
    Nil,
    List(Vec<IdField>),
}

impl IdParameters {
    /// Construct and validate a parenthesized ID parameter list. An empty
    /// vector is valid and serializes as `()`, not as NIL.
    pub fn list(fields: Vec<IdField>) -> Result<Self> {
        let parameters = Self::List(fields);
        parameters.validate()?;
        Ok(parameters)
    }

    /// Validate RFC 2971 cardinality, octet-length, duplicate-field, and
    /// CHAR8 constraints. Command construction performs this validation even
    /// if the public fields were mutated after construction.
    pub fn validate(&self) -> Result<()> {
        validate_id_parameters_inner(self).map_err(Error::InvalidInput)
    }

    /// Borrow the ordered field/value pairs when this value is a list.
    pub fn as_list(&self) -> Option<&[IdField]> {
        match self {
            Self::Nil => None,
            Self::List(fields) => Some(fields),
        }
    }
}

pub(crate) fn validate_id_parameters_inner(
    parameters: &IdParameters,
) -> std::result::Result<(), String> {
    let IdParameters::List(fields) = parameters else {
        return Ok(());
    };

    if fields.len() > ID_MAX_FIELDS {
        return Err(format!(
            "ID parameter lists must not contain more than {ID_MAX_FIELDS} field-value pairs"
        ));
    }

    let mut seen = std::collections::HashSet::with_capacity(fields.len());
    for field in fields {
        validate_id_field(field)?;
        if !seen.insert(field.name.to_ascii_lowercase()) {
            return Err(
                "ID parameter lists must not contain duplicate field names (compared case-insensitively)"
                    .to_owned(),
            );
        }
    }
    Ok(())
}

fn validate_id_field(field: &IdField) -> std::result::Result<(), String> {
    validate_id_string(&field.name, ID_MAX_FIELD_OCTETS, "ID field strings")?;
    if let Some(value) = &field.value {
        validate_id_string(value, ID_MAX_VALUE_OCTETS, "ID value strings")?;
    }
    Ok(())
}

fn validate_id_string(
    value: &[u8],
    max_octets: usize,
    description: &str,
) -> std::result::Result<(), String> {
    if value.len() > max_octets {
        return Err(format!(
            "{description} must not be longer than {max_octets} octets"
        ));
    }
    if value.contains(&0) {
        return Err(format!(
            "{description} must not contain NUL because IMAP strings are CHAR8"
        ));
    }
    Ok(())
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
    /// Extended data items returned in the optional RFC 9051 LIST suffix.
    pub extended: Vec<ListExtendedItem>,
}

/// A typed extended data item in a LIST response.
///
/// Standard items with defined structure are represented directly. Unknown or
/// future extension items retain their tag and generic tagged extension value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListExtendedItem {
    /// Previous name of a renamed, deleted, or canonicalized mailbox.
    OldName(String),
    /// Selection options satisfied by one or more child mailboxes. The wire
    /// form always quotes each returned selection option.
    ChildInfo(Vec<String>),
    /// A future or vendor extended data item preserved in generic form.
    Other { tag: String, value: Value },
}

/// A nested value component for a LIST extension option.
///
/// Components use the RFC 5258 `option-val-comp` structure. String components
/// are serialized as IMAP astrings; nested lists must be non-empty. Command
/// construction validates both constraints instead of treating extension data
/// as opaque protocol text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListExtendedOptionValue {
    /// One astring component. Quoting is chosen by the command serializer.
    AString(String),
    /// A nested parenthesized component list.
    List(Vec<ListExtendedOptionValue>),
}

/// A forward-compatible LIST extension option.
///
/// `name` must be a valid IMAP atom, including registered standard-track or
/// vendor extension names. When `value` is present it is serialized as the
/// parenthesized RFC 5258 `option-value`; the outer and nested component lists
/// must be non-empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListExtendedOption {
    pub name: String,
    pub value: Option<Vec<ListExtendedOptionValue>>,
}

/// A typed LIST selection option.
///
/// `RecursiveMatch` is valid only when a base selection option is also
/// present. `Subscribed` is the standard base option; because extension
/// options syntactically include the base-option production, an extension can
/// also satisfy this grammar requirement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListSelectOption {
    Subscribed,
    Remote,
    RecursiveMatch,
    Extension(ListExtendedOption),
}

/// A typed LIST return option.
///
/// `Status` corresponds to `STATUS (status-att *(SP status-att))` and must
/// contain at least one item. Extension options retain the generic RFC 5258
/// shape for capabilities not yet known to this crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListReturnOption {
    Subscribed,
    Children,
    Status(Vec<StatusItem>),
    Extension(ListExtendedOption),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusItem {
    Messages,
    Recent,
    UidNext,
    UidValidity,
    Unseen,
    Deleted,
    DeletedStorage,
    Size,
    HighestModSeq,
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
            StatusItem::DeletedStorage => "DELETED-STORAGE",
            StatusItem::Size => "SIZE",
            StatusItem::HighestModSeq => "HIGHESTMODSEQ",
        }
    }
}

/// Largest value permitted by the RFC 9051/RFC 9208 unsigned 63-bit
/// `number64` production used for quota usage and limits.
pub const MAX_QUOTA_VALUE: u64 = 9_223_372_036_854_775_807;

fn validate_quota_value(value: u64, description: &str) -> Result<()> {
    if value > MAX_QUOTA_VALUE {
        return Err(Error::InvalidInput(format!(
            "{description} must fit in an unsigned 63-bit integer"
        )));
    }
    Ok(())
}

fn validate_quota_resource_atom(value: &str) -> Result<()> {
    if value.is_empty()
        || !value.bytes().all(|byte| {
            byte.is_ascii_graphic()
                && !matches!(byte, b'(' | b')' | b'{' | b'%' | b'*' | b'"' | b'\\' | b']')
        })
    {
        return Err(Error::InvalidInput(
            "quota resource names must be non-empty IMAP atoms".into(),
        ));
    }
    Ok(())
}

/// A typed IMAP quota resource name.
///
/// The four RFC 9208 registered names are represented directly. Unknown or
/// future registered names are preserved exactly in `Extension`, including
/// their wire capitalization, so implementations can round-trip resources not
/// yet known to this crate.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum QuotaResourceName {
    Storage,
    Message,
    Mailbox,
    AnnotationStorage,
    Extension(String),
}

impl QuotaResourceName {
    /// Parse a resource-name atom, recognizing registered names
    /// case-insensitively and preserving unknown names exactly.
    pub fn parse(value: &str) -> Result<Self> {
        validate_quota_resource_atom(value)?;
        if value.eq_ignore_ascii_case("STORAGE") {
            Ok(Self::Storage)
        } else if value.eq_ignore_ascii_case("MESSAGE") {
            Ok(Self::Message)
        } else if value.eq_ignore_ascii_case("MAILBOX") {
            Ok(Self::Mailbox)
        } else if value.eq_ignore_ascii_case("ANNOTATION-STORAGE") {
            Ok(Self::AnnotationStorage)
        } else {
            Ok(Self::Extension(value.to_owned()))
        }
    }

    /// Validate an enum value constructed directly rather than through
    /// [`QuotaResourceName::parse`].
    pub fn validate(&self) -> Result<()> {
        if let Self::Extension(value) = self {
            validate_quota_resource_atom(value)?;
        }
        Ok(())
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Storage => "STORAGE",
            Self::Message => "MESSAGE",
            Self::Mailbox => "MAILBOX",
            Self::AnnotationStorage => "ANNOTATION-STORAGE",
            Self::Extension(value) => value.as_str(),
        }
    }
}

impl TryFrom<&str> for QuotaResourceName {
    type Error = Error;

    fn try_from(value: &str) -> Result<Self> {
        Self::parse(value)
    }
}

/// One resource triplet in a QUOTA response: name, current usage, and limit.
///
/// Usage and limit are unsigned 63-bit values. The client intentionally does
/// not enforce a usage/lower-than-limit relationship: quota usage can race or
/// exceed soft limits in deployed systems, and the response is transport data
/// rather than a capacity promise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaResource {
    pub name: QuotaResourceName,
    pub usage: u64,
    pub limit: u64,
}

impl QuotaResource {
    pub fn new(name: QuotaResourceName, usage: u64, limit: u64) -> Result<Self> {
        name.validate()?;
        validate_quota_value(usage, "quota resource usage")?;
        validate_quota_value(limit, "quota resource limits")?;
        Ok(Self { name, usage, limit })
    }
}

/// One resource limit in a SETQUOTA command.
///
/// A limit of zero means that any usage is prohibited. Limits larger than
/// [`MAX_QUOTA_VALUE`] cannot be represented in the RFC 9208 `number64`
/// production and are rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaLimit {
    pub name: QuotaResourceName,
    pub limit: u64,
}

impl QuotaLimit {
    pub fn new(name: QuotaResourceName, limit: u64) -> Result<Self> {
        name.validate()?;
        validate_quota_value(limit, "quota resource limits")?;
        Ok(Self { name, limit })
    }
}

/// A typed untagged QUOTA response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quota {
    pub root: String,
    pub resources: Vec<QuotaResource>,
}

/// A typed untagged QUOTAROOT response.
///
/// `roots` may be empty: the mailbox is not currently covered by a quota root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaRoot {
    pub mailbox: String,
    pub roots: Vec<String>,
}

/// Aggregated result of a GETQUOTAROOT command.
///
/// The QUOTAROOT response supplies `mailbox` and `roots`, while `quotas`
/// contains every QUOTA response observed for the command in wire order. An
/// empty `roots` vector is preserved rather than collapsing the result to an
/// empty quota list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailboxQuotas {
    pub mailbox: String,
    pub roots: Vec<String>,
    pub quotas: Vec<Quota>,
}

impl MailboxQuotas {
    pub fn quota_for_root(&self, root: &str) -> Option<&Quota> {
        self.quotas.iter().find(|quota| quota.root == root)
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
    /// RFC 9208 DELETED-STORAGE value in units of 1024 octets.
    pub deleted_storage: Option<u64>,
    pub size: Option<u64>,
    /// Highest mailbox modification sequence reported by HIGHESTMODSEQ.
    pub highest_modseq: Option<u64>,
    /// `Some(true)` after HIGHESTMODSEQ and `Some(false)` after NOMODSEQ.
    /// `None` means no mod-sequence support information has been observed.
    pub modseq_supported: Option<bool>,
}

/// A typed NAMESPACE response: personal, other-users', and shared namespace
/// classes in wire order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NamespaceResponse {
    pub personal: Vec<NamespaceDescription>,
    pub other_users: Vec<NamespaceDescription>,
    pub shared: Vec<NamespaceDescription>,
}

/// One namespace prefix and its hierarchy delimiter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamespaceDescription {
    pub prefix: String,
    pub delimiter: Option<char>,
    pub extensions: Vec<NamespaceExtension>,
}

/// A NAMESPACE response extension. Extension names and values use the string
/// forms required by RFC 2342 rather than generic atoms or arbitrary values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamespaceExtension {
    pub name: String,
    pub values: Vec<String>,
}

/// The literal representation used for one APPEND message payload.
///
/// Ordinary literals exclude NUL octets. `Literal8` is the fully
/// eight-bit-transparent form defined by the IMAP BINARY extension and may
/// contain arbitrary octets, including NUL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AppendLiteralKind {
    Literal,
    Literal8,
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
    OverQuota,
    UidNext(u32),
    UidValidity(u32),
    Unseen(u32),
    AppendUid {
        uid_validity: u32,
        uid: u32,
    },
    /// MULTIAPPEND form of APPENDUID. The compact UID set is preserved in
    /// wire form rather than being expanded into unbounded memory.
    AppendUidSet {
        uid_validity: u32,
        uid_set: String,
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
    /// Compact members of the ESEARCH `ALL` sequence-set, preserving the wire
    /// representation exactly.
    ///
    /// Keeping the compact form avoids materializing large ranges and preserves
    /// wildcard endpoints (`*`). Use [`SequenceSet::expand_bounded`] only when
    /// the caller explicitly wants individual numbers and can accept the
    /// resulting memory cost.
    pub all: Option<SequenceSet>,
    /// Highest mod-sequence of the reported results when using CONDSTORE's
    /// MODSEQ search criterion with an extended SEARCH command.
    pub modseq: Option<u64>,
    pub count: Option<u32>,
}

/// Typed ENVELOPE data. Textual envelope fields retain their original bytes
/// because IMAP nstring data is CHAR8 and is not guaranteed to be UTF-8.
/// `None` represents wire NIL. Address lists use empty vectors for wire NIL;
/// empty parenthesized address lists are invalid and rejected by the parser.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Envelope {
    pub date: Option<Vec<u8>>,
    pub subject: Option<Vec<u8>>,
    pub from: Vec<EnvelopeAddress>,
    pub sender: Vec<EnvelopeAddress>,
    pub reply_to: Vec<EnvelopeAddress>,
    pub to: Vec<EnvelopeAddress>,
    pub cc: Vec<EnvelopeAddress>,
    pub bcc: Vec<EnvelopeAddress>,
    pub in_reply_to: Option<Vec<u8>>,
    pub message_id: Option<Vec<u8>>,
}

/// One address tuple inside an ENVELOPE address list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeAddress {
    pub name: Option<Vec<u8>>,
    pub adl: Option<Vec<u8>>,
    pub mailbox: Option<Vec<u8>>,
    pub host: Option<Vec<u8>>,
}

/// Parsed MIME body structure for a FETCH BODY or BODYSTRUCTURE item.
#[derive(Debug, Clone, PartialEq)]
pub enum BodyStructure {
    SinglePart(SinglePartBody),
    Multipart(MultipartBody),
}

/// A non-multipart body part. Media type and subtype retain their original
/// bytes because IMAP strings are CHAR8 rather than guaranteed UTF-8.
#[derive(Debug, Clone, PartialEq)]
pub struct SinglePartBody {
    pub media_type: Vec<u8>,
    pub media_subtype: Vec<u8>,
    pub fields: BodyFields,
    pub kind: BodyPartKind,
    pub extension: Option<Box<SinglePartExtension>>,
}

/// Type-specific suffix data for a single-part body structure.
#[derive(Debug, Clone, PartialEq)]
pub enum BodyPartKind {
    Basic,
    Text { lines: u64 },
    Message(Box<MessageBodyPart>),
}

/// Nested content of a MESSAGE/RFC822 or MESSAGE/GLOBAL body part.
#[derive(Debug, Clone, PartialEq)]
pub struct MessageBodyPart {
    pub envelope: Envelope,
    pub body: Box<BodyStructure>,
    pub lines: u64,
}

/// A multipart body structure. The multipart media type itself is implicit in
/// the IMAP wire representation; only the subtype is carried explicitly.
#[derive(Debug, Clone, PartialEq)]
pub struct MultipartBody {
    pub parts: Vec<BodyStructure>,
    pub media_subtype: Vec<u8>,
    pub extension: Option<Box<MultipartExtension>>,
}

/// Ordered MIME parameter name/value pairs.
pub type BodyParameters = Vec<(Vec<u8>, Vec<u8>)>;

/// Common body-part fields shared by basic, text, and message parts.
#[derive(Debug, Clone, PartialEq)]
pub struct BodyFields {
    /// `None` represents NIL. Parameter lists are flat name/value pairs on the
    /// wire and are represented here as ordered pairs.
    pub parameters: Option<BodyParameters>,
    pub id: Option<Vec<u8>>,
    pub description: Option<Vec<u8>>,
    pub encoding: Vec<u8>,
    /// Body-part size in octets. The formal grammar uses a 32-bit `number`,
    /// but RFC 9051 requires clients to tolerate 63-bit body-part sizes, so
    /// this revision-union representation accepts and preserves `number64`.
    pub octets: u64,
}

/// Content-Disposition data in a body structure extension.
#[derive(Debug, Clone, PartialEq)]
pub enum BodyDisposition {
    Nil,
    Value {
        disposition_type: Vec<u8>,
        parameters: Option<BodyParameters>,
    },
}

/// Content-Language data in a body structure extension.
#[derive(Debug, Clone, PartialEq)]
pub enum BodyLanguage {
    Nil,
    Single(Vec<u8>),
    List(Vec<Vec<u8>>),
}

/// Extension tail shared by single-part and multipart body structures.
///
/// The outer `Option` on each field records whether that positional field was
/// present on the wire. For location, the inner `Option` is the nstring value:
/// `Some(None)` means an explicitly present NIL location.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct BodyExtensionData {
    pub disposition: Option<BodyDisposition>,
    pub language: Option<BodyLanguage>,
    pub location: Option<Option<Vec<u8>>>,
    /// Future extension values, preserved in their generic protocol form.
    pub extensions: Vec<Value>,
}

/// Optional extension data for a single-part body structure.
#[derive(Debug, Clone, PartialEq)]
pub struct SinglePartExtension {
    /// MD5 nstring value; `None` means wire NIL.
    pub md5: Option<Vec<u8>>,
    pub data: BodyExtensionData,
}

/// Optional extension data for a multipart body structure.
#[derive(Debug, Clone, PartialEq)]
pub struct MultipartExtension {
    /// Multipart parameters; `None` means wire NIL.
    pub parameters: Option<BodyParameters>,
    pub data: BodyExtensionData,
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
    Envelope(Envelope),
    BodyStructure(BodyStructure),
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

pub(crate) fn validate_sequence_set_syntax(
    input: &str,
    allow_star: bool,
    context: &str,
) -> std::result::Result<(), String> {
    if input.is_empty() {
        return Err(format!("{context} must not be empty"));
    }
    if !input.is_ascii() {
        return Err(format!("{context} must be ASCII"));
    }

    for part in input.split(',') {
        if part.is_empty() {
            return Err(format!("{context} must not contain empty entries"));
        }

        let mut endpoints = part.split(':');
        validate_sequence_endpoint_syntax(
            endpoints.next().expect("split always yields one item"),
            allow_star,
            context,
        )?;
        if let Some(endpoint) = endpoints.next() {
            validate_sequence_endpoint_syntax(endpoint, allow_star, context)?;
            if endpoints.next().is_some() {
                return Err(format!("{context} ranges may contain only one ':'"));
            }
        }
    }
    Ok(())
}

fn validate_sequence_endpoint_syntax(
    endpoint: &str,
    allow_star: bool,
    context: &str,
) -> std::result::Result<(), String> {
    if endpoint == "*" {
        if allow_star {
            return Ok(());
        }
        return Err(format!("{context} must not contain '*'"));
    }
    if endpoint.is_empty() {
        return Err(format!(
            "{context} numbers and ranges must not have empty endpoints"
        ));
    }
    if !endpoint.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!(
            "{context} endpoints must be non-zero numbers or '*'"
        ));
    }
    if endpoint.len() > 1 && endpoint.starts_with('0') {
        return Err(format!("{context} numbers must not have leading zeroes"));
    }

    let value = endpoint
        .parse::<u32>()
        .map_err(|_| format!("{context} numbers must fit in an unsigned 32-bit integer"))?;
    if value == 0 {
        return Err(format!("{context} numbers must be non-zero"));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequenceSet(String);

impl SequenceSet {
    pub fn parse(input: &str) -> Result<Self> {
        validate_sequence_set_syntax(input, true, "sequence sets").map_err(Error::InvalidInput)?;
        Ok(Self(input.to_owned()))
    }

    pub(crate) fn from_validated(input: String) -> Self {
        Self(input)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether any endpoint in the sequence-set is the wildcard `*`.
    ///
    /// A wildcard cannot be expanded locally without knowing the mailbox size
    /// for message sequence numbers or the largest assigned UID for UIDs.
    pub fn contains_star(&self) -> bool {
        self.0.contains('*')
    }

    /// Materialize the sequence-set as individual numbers with an explicit
    /// memory bound.
    ///
    /// Each range is expanded in ascending order regardless of endpoint order,
    /// and duplicate or overlapping entries are preserved just as they are
    /// written in the sequence-set. `max_results` bounds the number of
    /// materialized entries, not the largest numeric value. Expansion fails
    /// for wildcard endpoints because their numeric value depends on mutable
    /// server-side mailbox state.
    pub fn expand_bounded(&self, max_results: usize) -> Result<Vec<u32>> {
        self.expand_inner(None, max_results)
    }

    /// Materialize the sequence-set, substituting a caller-supplied non-zero
    /// value for every wildcard `*` endpoint.
    ///
    /// The correct value depends on context: for message sequence numbers it
    /// is the current mailbox message count, while for UIDs it is the largest
    /// assigned UID. The caller is responsible for supplying the meaning
    /// appropriate to the protocol operation.
    pub fn expand_with_star(&self, star: u32, max_results: usize) -> Result<Vec<u32>> {
        if star == 0 {
            return Err(sequence_set_expansion_error(
                "the wildcard sequence-set endpoint must be non-zero",
            ));
        }
        self.expand_inner(Some(star), max_results)
    }

    fn expand_inner(&self, star: Option<u32>, max_results: usize) -> Result<Vec<u32>> {
        let mut expanded = Vec::new();
        for part in self.0.split(',') {
            if let Some((start, end)) = part.split_once(':') {
                if end.contains(':') {
                    return Err(sequence_set_expansion_error(
                        "sequence-set contains an invalid range",
                    ));
                }
                let start = parse_sequence_endpoint_for_expansion(start, star)?;
                let end = parse_sequence_endpoint_for_expansion(end, star)?;
                let low = start.min(end);
                let high = start.max(end);
                let len = u64::from(high) - u64::from(low) + 1;
                let total = (expanded.len() as u64).checked_add(len);
                if total.is_none_or(|total| total > max_results as u64) {
                    return Err(sequence_set_expansion_error(
                        "sequence-set expansion exceeds the caller-provided entry limit",
                    ));
                }
                let len = usize::try_from(len).map_err(|_| {
                    sequence_set_expansion_error("sequence-set expansion length is out of range")
                })?;
                expanded.try_reserve(len).map_err(|_| {
                    sequence_set_expansion_error("unable to allocate sequence-set expansion")
                })?;
                expanded.extend(low..=high);
            } else {
                if expanded.len() == max_results {
                    return Err(sequence_set_expansion_error(
                        "sequence-set expansion exceeds the caller-provided entry limit",
                    ));
                }
                expanded.push(parse_sequence_endpoint_for_expansion(part, star)?);
            }
        }
        Ok(expanded)
    }
}

/// Legacy SEARCH results, including the optional CONDSTORE mod-sequence.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LegacySearch {
    pub numbers: Vec<u32>,
    /// Highest mod-sequence of the reported results when requested with a
    /// MODSEQ search criterion.
    pub modseq: Option<u64>,
}

/// A SORT result, including the optional CONDSTORE mod-sequence suffix.
///
/// The wire representation does not say whether `numbers` are message sequence
/// numbers or UIDs. They are message sequence numbers when produced by SORT and
/// UIDs when produced by UID SORT; the typed client APIs document and preserve
/// that command-level distinction.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SortResult {
    pub numbers: Vec<u32>,
    /// Highest mod-sequence of the reported results when requested with a
    /// MODSEQ search criterion. RFC 7162 permits this suffix only after at
    /// least one result number.
    pub modseq: Option<u64>,
}

/// One thread-list in a THREAD response.
///
/// `members` is a chain of successive parent/child message numbers. When
/// `nested` is non-empty, each nested branch is a sibling sub-thread below the
/// final member. An empty `members` list represents a parent that did not match
/// the search or does not exist in the mailbox; its nested branches are then
/// siblings below that absent parent, as in RFC 5256's `((3)(5))` example.
///
/// The parser enforces the wire-shape invariants that a nested split contains
/// at least two branches and that empty-member lists only occur for such a
/// split. Message numbers are sequence numbers for THREAD and UIDs for UID
/// THREAD; the response itself does not carry that distinction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadBranch {
    pub members: Vec<u32>,
    pub nested: Vec<ThreadBranch>,
}

/// A charset name used by SORT and THREAD search criteria.
///
/// Names are validated using the restrictive MIME charset alphabet from
/// RFC 2978. Command serialization uses atom form when possible and quoted
/// form for otherwise-valid names containing IMAP atom-special characters such
/// as `%`, `{`, or `}`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Charset(String);

impl Charset {
    pub fn new(input: &str) -> Result<Self> {
        if input.is_empty()
            || !input.bytes().all(|byte| {
                byte.is_ascii_alphanumeric()
                    || matches!(
                        byte,
                        b'!' | b'#'
                            | b'$'
                            | b'%'
                            | b'&'
                            | b'\''
                            | b'+'
                            | b'-'
                            | b'^'
                            | b'_'
                            | b'`'
                            | b'{'
                            | b'}'
                            | b'~'
                    )
            })
        {
            return Err(Error::InvalidInput(
                "charset names must be non-empty MIME charset names".into(),
            ));
        }
        Ok(Self(input.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<&str> for Charset {
    type Error = Error;

    fn try_from(value: &str) -> Result<Self> {
        Self::new(value)
    }
}

/// Base sort keys defined by RFC 5256.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SortKey {
    Arrival,
    Cc,
    Date,
    From,
    Size,
    Subject,
    To,
}

impl SortKey {
    pub fn as_str(self) -> &'static str {
        match self {
            SortKey::Arrival => "ARRIVAL",
            SortKey::Cc => "CC",
            SortKey::Date => "DATE",
            SortKey::From => "FROM",
            SortKey::Size => "SIZE",
            SortKey::Subject => "SUBJECT",
            SortKey::To => "TO",
        }
    }
}

/// One sort criterion. RFC 5256's REVERSE modifier applies to exactly one
/// sort key rather than to the complete sort program.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SortCriterion {
    pub key: SortKey,
    pub reverse: bool,
}

impl SortCriterion {
    pub const fn new(key: SortKey, reverse: bool) -> Self {
        Self { key, reverse }
    }

    pub const fn ascending(key: SortKey) -> Self {
        Self::new(key, false)
    }

    pub const fn descending(key: SortKey) -> Self {
        Self::new(key, true)
    }
}

impl From<SortKey> for SortCriterion {
    fn from(key: SortKey) -> Self {
        Self::ascending(key)
    }
}

/// A threading algorithm for THREAD and UID THREAD.
///
/// `ORDEREDSUBJECT` and `REFERENCES` are the base algorithms registered by
/// RFC 5256. `Extension` preserves forward compatibility with additional
/// IANA-registered algorithms advertised in `THREAD=<algorithm>` capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ThreadAlgorithm {
    OrderedSubject,
    References,
    Extension(String),
}

impl ThreadAlgorithm {
    pub fn extension(name: &str) -> Result<Self> {
        if name.is_empty()
            || !name.bytes().all(|byte| {
                byte.is_ascii_graphic()
                    && !matches!(byte, b'(' | b')' | b'{' | b'%' | b'*' | b'"' | b'\\' | b']')
            })
        {
            return Err(Error::InvalidInput(
                "threading algorithm extensions must be non-empty IMAP atoms".into(),
            ));
        }
        Ok(Self::Extension(name.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        match self {
            ThreadAlgorithm::OrderedSubject => "ORDEREDSUBJECT",
            ThreadAlgorithm::References => "REFERENCES",
            ThreadAlgorithm::Extension(name) => name.as_str(),
        }
    }
}

/// A typed VANISHED response. `earlier` distinguishes expunge history caused
/// by QRESYNC resynchronization from live removals in the selected mailbox.
/// UIDs remain compact and are never expanded implicitly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vanished {
    pub earlier: bool,
    pub uids: SequenceSet,
}

/// Parameters for a SELECT or EXAMINE QRESYNC resynchronization.
///
/// All sequence-sets are compact wire representations. RFC 7162 forbids `*` in
/// these sets; command construction validates that constraint. Callers are
/// responsible for supplying sequence-match data whose two sets correspond in
/// ascending order, as required by the server-side algorithm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QResyncSelection {
    pub uid_validity: u32,
    pub highest_modseq: u64,
    pub known_uids: Option<SequenceSet>,
    pub sequence_match_data: Option<(SequenceSet, SequenceSet)>,
}

/// The first search data response returned by SEARCH or UID SEARCH.
///
/// Legacy SEARCH responses enumerate individual numbers, while ESEARCH
/// responses retain all extended return data. In particular, ESEARCH `ALL`
/// remains a compact [`SequenceSet`], avoiding implicit memory expansion and
/// preserving wildcard endpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SearchResponse {
    /// Explicitly enumerated members from a legacy SEARCH response, including
    /// optional CONDSTORE mod-sequence metadata.
    Legacy(LegacySearch),
    /// Extended ESEARCH return data.
    ESearch(ESearch),
}

impl SearchResponse {
    /// Enumerated members when the response used legacy SEARCH form.
    pub fn as_numbers(&self) -> Option<&[u32]> {
        match self {
            SearchResponse::Legacy(search) => Some(&search.numbers),
            _ => None,
        }
    }

    /// Extended return data when the response used ESEARCH form.
    pub fn as_esearch(&self) -> Option<&ESearch> {
        match self {
            SearchResponse::ESearch(esearch) => Some(esearch),
            _ => None,
        }
    }
}

fn sequence_set_expansion_error(message: &str) -> Error {
    Error::InvalidInput(message.into())
}

fn parse_sequence_endpoint_for_expansion(input: &str, star: Option<u32>) -> Result<u32> {
    if input == "*" {
        return star.ok_or_else(|| {
            sequence_set_expansion_error(
                "sequence-sets containing '*' cannot be expanded without server mailbox state",
            )
        });
    }
    input.parse::<u32>().map_err(|_| {
        sequence_set_expansion_error("sequence-set endpoint is not a valid unsigned 32-bit number")
    })
}

impl TryFrom<&str> for SequenceSet {
    type Error = Error;

    fn try_from(value: &str) -> Result<Self> {
        Self::parse(value)
    }
}
