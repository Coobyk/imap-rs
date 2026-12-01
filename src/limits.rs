use crate::error::{Error, Result};
use crate::transport::DEFAULT_MAX_LOGICAL_RESPONSE_BYTES;

/// Default maximum number of message or UID numbers materialized when an
/// ESEARCH `ALL` sequence-set is expanded for the vector-valued search APIs.
///
/// Parsed ESEARCH results preserve their compact sequence-set representation,
/// so this bound does not affect parsing or compact-preserving client APIs. It
/// prevents compatibility conversion of a small wire representation such as
/// `1:4294967295` from causing an unbounded allocation.
pub const DEFAULT_MAX_EXPANDED_SEQUENCE_RESULTS: usize = 100_000;

/// Memory-use limits applied while reading and processing protocol data.
///
/// The limits are conservative defaults intended to prevent malicious or
/// malformed peers from causing unbounded memory use. They can be tightened or
/// relaxed for deployments with known message-size requirements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtocolLimits {
    max_logical_response_bytes: usize,
    max_expanded_sequence_results: usize,
}

impl ProtocolLimits {
    /// Create limits with explicit values.
    ///
    /// `max_logical_response_bytes` must be non-zero because no valid IMAP
    /// response can fit in zero bytes. `max_expanded_sequence_results` may be
    /// zero, which makes vector-valued search compatibility conversion reject
    /// every non-empty compact ESEARCH `ALL` expansion while leaving compact-
    /// preserving parsing and client APIs unaffected.
    pub fn new(
        max_logical_response_bytes: usize,
        max_expanded_sequence_results: usize,
    ) -> Result<Self> {
        if max_logical_response_bytes == 0 {
            return Err(Error::InvalidInput(
                "maximum logical response size must be non-zero".into(),
            ));
        }
        Ok(Self {
            max_logical_response_bytes,
            max_expanded_sequence_results,
        })
    }

    /// Maximum size of one logical response after all literals are expanded.
    pub fn max_logical_response_bytes(&self) -> usize {
        self.max_logical_response_bytes
    }

    /// Maximum number of entries materialized when vector-valued search APIs
    /// expand an ESEARCH `ALL` set.
    pub fn max_expanded_sequence_results(&self) -> usize {
        self.max_expanded_sequence_results
    }

    /// Return a copy with a different logical-response size limit.
    pub fn with_max_logical_response_bytes(mut self, limit: usize) -> Result<Self> {
        if limit == 0 {
            return Err(Error::InvalidInput(
                "maximum logical response size must be non-zero".into(),
            ));
        }
        self.max_logical_response_bytes = limit;
        Ok(self)
    }

    /// Return a copy with a different ESEARCH expansion limit.
    pub fn with_max_expanded_sequence_results(mut self, limit: usize) -> Self {
        self.max_expanded_sequence_results = limit;
        self
    }
}

impl Default for ProtocolLimits {
    fn default() -> Self {
        Self {
            max_logical_response_bytes: DEFAULT_MAX_LOGICAL_RESPONSE_BYTES,
            max_expanded_sequence_results: DEFAULT_MAX_EXPANDED_SEQUENCE_RESULTS,
        }
    }
}
