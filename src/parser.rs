use crate::error::Result;
use crate::response::Response;

/// Parse one complete logical IMAP response.
///
/// The input may contain embedded literals but must end at the final CRLF for
/// the response. Logical response assembly is performed by the transport layer.
pub fn parse_response(input: &[u8]) -> Result<Response> {
    let _ = input;
    todo!("implemented by the protocol parser workstream")
}
