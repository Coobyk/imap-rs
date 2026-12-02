//! A small, dependency-conscious IMAP client implementation written in Rust.
//!
//! The crate implements the IMAP protocol itself rather than wrapping an
//! existing IMAP protocol crate. It is intended to support both IMAP4rev1
//! interoperability and IMAP4rev2 (RFC 9051) behavior.

pub mod auth;
pub mod client;
pub mod command;
pub mod error;
pub mod limits;
pub mod mutf7;
pub mod parser;
pub mod response;
pub mod sync;
pub mod transport;
pub mod types;

pub use client::{
    AppendMessage, AppendUid, AppendUidSet, CapabilitySnapshot, Client, ClientConfig,
    CommandResult, CopyUid, FetchChunk, ImapRevision, OperationResult,
};
pub use error::{Error, Result};
pub use limits::{DEFAULT_MAX_EXPANDED_SEQUENCE_RESULTS, ProtocolLimits};
pub use response::{Response, UntaggedResponse};
pub use sync::{
    FetchUidObservation, HighestModSeqTracker, QresyncRebaseOutcome, UidMap, UidMapEvent,
    UidMapEventOutcome, VanishedOutcome, VanishedRemoval,
};
pub use types::{
    BodyDisposition, BodyExtensionData, BodyFields, BodyLanguage, BodyParameters, BodyPartKind,
    BodyStructure, Charset, ESearch, Envelope, EnvelopeAddress, FetchItem, FetchPartial,
    FetchResponse, Flag, ID_MAX_FIELD_OCTETS, ID_MAX_FIELDS, ID_MAX_VALUE_OCTETS, IdField,
    IdParameters, LegacySearch, ListExtendedItem, ListExtendedOption, ListExtendedOptionValue,
    ListReturnOption, ListSelectOption, MAX_QUOTA_VALUE, MailboxInfo, MailboxQuotas, MailboxStatus,
    MessageBodyPart, MultipartBody, MultipartExtension, NamespaceDescription, NamespaceExtension,
    NamespaceResponse, QResyncSelection, Quota, QuotaLimit, QuotaResource, QuotaResourceName,
    QuotaRoot, ResponseCode, SearchResponse, SequenceSet, SinglePartBody, SinglePartExtension,
    SortCriterion, SortKey, SortResult, Status, StatusItem, ThreadAlgorithm, ThreadBranch, Value,
    Vanished,
};
