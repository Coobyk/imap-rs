use crate::error::{Error, Result};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, BufStream};

pub trait IoStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T> IoStream for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

pub type BoxedStream = Box<dyn IoStream>;
pub type BufferedStream = BufStream<BoxedStream>;

/// Read one logical IMAP response, including any literals embedded before the
/// final CRLF. Implemented by the client/transport workstream.
pub async fn read_logical_response(stream: &mut BufferedStream) -> Result<Vec<u8>> {
    let mut response = Vec::new();

    loop {
        let mut chunk = Vec::new();
        let read = stream.read_until(b'\n', &mut chunk).await?;
        if read == 0 {
            return Err(Error::Protocol(
                "connection closed before the end of an IMAP response".into(),
            ));
        }
        if !chunk.ends_with(b"\r\n") {
            return Err(Error::Protocol(
                "IMAP response line was not terminated with CRLF".into(),
            ));
        }

        response.extend_from_slice(&chunk);
        let Some(literal_len) = literal_len_at_line_end(&chunk)? else {
            return Ok(response);
        };

        read_literal(stream, &mut response, literal_len).await?;
    }
}

fn literal_len_at_line_end(chunk: &[u8]) -> Result<Option<usize>> {
    let line = &chunk[..chunk.len() - 2];
    let Some(open_brace) = line.iter().rposition(|byte| *byte == b'{') else {
        return Ok(None);
    };

    let marker = &line[open_brace..];
    if !marker.ends_with(b"}") {
        if marker.len() == 1
            || marker[1..]
                .iter()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'+' | b'-'))
        {
            return Err(Error::Protocol(
                "malformed literal marker before CRLF".into(),
            ));
        }
        return Ok(None);
    }

    if marker.len() < 3 {
        return Err(Error::Protocol(
            "malformed literal marker before CRLF".into(),
        ));
    }

    let inner = &marker[1..marker.len() - 1];
    let (digits, _) = match inner.split_last() {
        Some((sign @ (b'+' | b'-'), rest)) => (rest, *sign),
        _ => (inner, 0),
    };

    if digits.is_empty() || !digits.iter().all(|byte| byte.is_ascii_digit()) {
        return Err(Error::Protocol(
            "malformed literal marker before CRLF".into(),
        ));
    }

    let digit_string = std::str::from_utf8(digits)
        .map_err(|_| Error::Protocol("malformed literal marker before CRLF".into()))?;
    let length = digit_string
        .parse::<usize>()
        .map_err(|_| Error::Protocol("literal length is too large".into()))?;
    Ok(Some(length))
}

async fn read_literal(
    stream: &mut BufferedStream,
    response: &mut Vec<u8>,
    literal_len: usize,
) -> Result<()> {
    let mut remaining = literal_len;
    let mut buffer = [0_u8; 8192];

    while remaining > 0 {
        let amount = remaining.min(buffer.len());
        let read = stream.read(&mut buffer[..amount]).await?;
        if read == 0 {
            return Err(Error::Protocol(
                "connection closed inside an IMAP literal".into(),
            ));
        }
        response.extend_from_slice(&buffer[..read]);
        remaining -= read;
    }

    Ok(())
}
