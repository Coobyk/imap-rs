use crate::error::Result;
use tokio::io::{AsyncRead, AsyncWrite, BufStream};

pub trait IoStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T> IoStream for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

pub type BoxedStream = Box<dyn IoStream>;
pub type BufferedStream = BufStream<BoxedStream>;

/// Read one logical IMAP response, including any literals embedded before the
/// final CRLF. Implemented by the client/transport workstream.
pub async fn read_logical_response(stream: &mut BufferedStream) -> Result<Vec<u8>> {
    let _ = stream;
    todo!("implemented by the client/transport workstream")
}
