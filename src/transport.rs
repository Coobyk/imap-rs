use crate::error::{Error, Result};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, BufStream};

pub trait IoStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T> IoStream for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

pub type BoxedStream = Box<dyn IoStream>;
pub type BufferedStream = BufStream<BoxedStream>;

/// Default upper bound for one logical response after literal expansion.
///
/// IMAP FETCH responses can legitimately contain large message bodies, so this
/// is intentionally generous. It still prevents an unbounded memory allocation
/// when a peer is malicious, buggy, or the connection is misused.
pub const DEFAULT_MAX_LOGICAL_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

/// Read one logical IMAP response, including any literals embedded before the
/// final CRLF.
pub async fn read_logical_response(stream: &mut BufferedStream) -> Result<Vec<u8>> {
    read_logical_response_with_limit(stream, DEFAULT_MAX_LOGICAL_RESPONSE_BYTES).await
}

/// Read one logical IMAP response with an explicit expanded-size limit.
///
/// The limit applies to the complete logical response, including line bytes and
/// literal payloads. Declaring a literal larger than the remaining budget is
/// rejected before the payload is read.
pub async fn read_logical_response_with_limit(
    stream: &mut BufferedStream,
    max_response_bytes: usize,
) -> Result<Vec<u8>> {
    if max_response_bytes == 0 {
        return Err(Error::InvalidInput(
            "maximum logical response size must be non-zero".into(),
        ));
    }

    let mut response = Vec::new();

    loop {
        let line = read_limited_crlf_line(stream, &mut response, max_response_bytes).await?;
        let Some(literal_len) = literal_len_at_line_end(&line)? else {
            return Ok(response);
        };

        let remaining_budget = max_response_bytes - response.len();
        if literal_len > remaining_budget {
            return Err(Error::Protocol(
                "IMAP literal exceeds the maximum logical response size".into(),
            ));
        }
        read_literal(stream, &mut response, literal_len).await?;
    }
}

async fn read_limited_crlf_line(
    stream: &mut BufferedStream,
    response: &mut Vec<u8>,
    max_response_bytes: usize,
) -> Result<Vec<u8>> {
    let mut line = Vec::new();

    loop {
        let used = response.len() + line.len();
        if used >= max_response_bytes {
            return Err(Error::Protocol(
                "IMAP response exceeds the maximum logical response size".into(),
            ));
        }
        let remaining_budget = max_response_bytes - used;

        let (newline_index, consume_len) = {
            let available = stream.fill_buf().await?;
            if available.is_empty() {
                return Err(Error::Protocol(
                    "connection closed before the end of an IMAP response".into(),
                ));
            }

            let scan_len = available.len().min(remaining_budget);
            let newline_index = available[..scan_len].iter().position(|byte| *byte == b'\n');
            let consume_len = newline_index.map_or(scan_len, |index| index + 1);
            (newline_index, consume_len)
        };

        {
            let available = stream.fill_buf().await?;
            line.extend_from_slice(&available[..consume_len]);
        }
        stream.consume(consume_len);

        if newline_index.is_some() {
            if !line.ends_with(b"\r\n") {
                return Err(Error::Protocol(
                    "IMAP response line was not terminated with CRLF".into(),
                ));
            }
            response.extend_from_slice(&line);
            return Ok(line);
        }
    }
}

fn literal_len_at_line_end(chunk: &[u8]) -> Result<Option<usize>> {
    let line = &chunk[..chunk.len() - 2];
    let Some(open_brace) = line.iter().rposition(|byte| *byte == b'{') else {
        return Ok(None);
    };

    let marker = &line[open_brace..];
    if !marker.ends_with(b"}") {
        let starts_like_literal =
            marker.len() == 1 || marker[1].is_ascii_digit() || matches!(marker[1], b'+' | b'-');
        if starts_like_literal {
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncWriteExt, duplex};

    #[tokio::test]
    async fn response_size_limit_is_enforced_before_a_line_is_complete() {
        let (client_side, mut server_side) = duplex(1024);
        server_side
            .write_all(b"* OK this response is too long\r\n")
            .await
            .expect("write should succeed");
        drop(server_side);

        let mut stream = BufStream::new(Box::new(client_side) as BoxedStream);
        let error = read_logical_response_with_limit(&mut stream, 12)
            .await
            .expect_err("oversized response must be rejected");
        assert!(matches!(error, Error::Protocol(_)));
    }

    #[tokio::test]
    async fn declared_literal_size_is_checked_before_payload_is_read() {
        let (client_side, mut server_side) = duplex(1024);
        server_side
            .write_all(b"* X {20}\r\nabc")
            .await
            .expect("write should succeed");
        drop(server_side);

        let mut stream = BufStream::new(Box::new(client_side) as BoxedStream);
        let error = read_logical_response_with_limit(&mut stream, 12)
            .await
            .expect_err("oversized literal must be rejected");
        assert!(matches!(error, Error::Protocol(_)));
    }
}
