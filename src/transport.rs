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
        let first_line = response.is_empty();
        let line = read_limited_crlf_line(stream, response.len(), max_response_bytes).await?;
        let literal_len = if !first_line || response_can_contain_literals(&line) {
            literal_len_at_line_end(&line)?
        } else {
            None
        };
        response.extend_from_slice(&line);
        let Some(literal_len) = literal_len else {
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

/// Literal framing information presented before a literal payload is read.
#[derive(Debug, Clone, Copy)]
pub struct LiteralHeader<'a> {
    /// Position of this literal among literals in the current logical response.
    pub index: usize,
    /// Whether the wire representation is an IMAP4rev2 literal8 (`~{n}`).
    pub literal8: bool,
    /// Literal length declared by the peer.
    pub declared_len: usize,
    /// Control bytes since the previous literal (or response start) before the marker.
    pub context: &'a [u8],
}

/// One chunk of a streamed literal payload.
#[derive(Debug, Clone, Copy)]
pub struct LiteralChunk<'a> {
    /// Position of this literal among literals in the current logical response.
    pub index: usize,
    /// Zero-based byte offset within the literal payload.
    pub offset: usize,
    /// Payload bytes. Chunks are at most an internal transport buffer in size.
    pub bytes: &'a [u8],
}

/// Callbacks used while reading a logical response with selected literals streamed.
///
/// `disposition` is invoked after literal framing has been validated but before
/// payload bytes are consumed. Returning true streams the payload through
/// `chunk` and retains only zero-length literal framing in the returned response
/// so the normal parser can still validate its structure. Returning false retains
/// the payload in the response and counts it against the logical-response memory
/// limit exactly as the non-streaming reader does.
pub trait LiteralStreamHandler {
    fn disposition(&mut self, header: LiteralHeader<'_>) -> Result<bool>;
    fn chunk(&mut self, chunk: LiteralChunk<'_>) -> Result<()>;
}

/// Read one logical response while streaming selected literal payloads.
///
/// The returned byte vector is structurally parseable, but every streamed literal
/// is represented as an empty literal of the same literal kind. Payload bytes of
/// streamed literals are delivered incrementally and are not counted as retained
/// response memory. Non-streamed literals retain the ordinary bounded-memory
/// behavior. A malformed response, truncated literal, or callback error leaves
/// the caller responsible for treating the connection as desynchronized.
pub async fn read_logical_response_with_streaming_literals<H>(
    stream: &mut BufferedStream,
    max_response_bytes: usize,
    handler: &mut H,
) -> Result<Vec<u8>>
where
    H: LiteralStreamHandler,
{
    if max_response_bytes == 0 {
        return Err(Error::InvalidInput(
            "maximum logical response size must be non-zero".into(),
        ));
    }

    let mut response = Vec::new();
    let mut literal_index = 0_usize;

    loop {
        let first_line = response.is_empty();
        let line = read_limited_crlf_line(stream, response.len(), max_response_bytes).await?;
        let marker = if !first_line || response_can_contain_literals(&line) {
            literal_marker_at_line_end(&line)?
        } else {
            None
        };
        let Some(marker) = marker else {
            response.extend_from_slice(&line);
            return Ok(response);
        };

        let context_end = if marker.literal8 {
            marker.open_brace.saturating_sub(1)
        } else {
            marker.open_brace
        };
        let header = LiteralHeader {
            index: literal_index,
            literal8: marker.literal8,
            declared_len: marker.len,
            context: &line[..context_end],
        };
        let stream_literal = handler.disposition(header)?;
        if stream_literal {
            response.extend_from_slice(&line[..marker.open_brace]);
            response.extend_from_slice(b"{0}\r\n");
        } else {
            response.extend_from_slice(&line);
            let remaining_budget = max_response_bytes - response.len();
            if marker.len > remaining_budget {
                return Err(Error::Protocol(
                    "IMAP literal exceeds the maximum logical response size".into(),
                ));
            }
        }
        literal_index += 1;

        if stream_literal {
            read_literal_streaming(
                stream,
                marker.len,
                marker.literal8,
                literal_index - 1,
                handler,
            )
            .await?;
        } else {
            read_literal(stream, &mut response, marker.len).await?;
        }
    }
}

async fn read_limited_crlf_line(
    stream: &mut BufferedStream,
    retained_response_bytes: usize,
    max_response_bytes: usize,
) -> Result<Vec<u8>> {
    let mut line = Vec::new();

    loop {
        let used = retained_response_bytes + line.len();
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
            return Ok(line);
        }
    }
}

fn response_can_contain_literals(chunk: &[u8]) -> bool {
    let line = &chunk[..chunk.len() - 2];
    if line.first() != Some(&b'*') {
        return false;
    }

    let (first, rest) = split_response_token(skip_spaces(&line[1..]));
    if first.is_empty() {
        return false;
    }

    if first.iter().all(|byte| byte.is_ascii_digit()) {
        let (name, _) = split_response_token(skip_spaces(rest));
        return !token_is_one_of(name, &["EXISTS", "RECENT", "EXPUNGE"]);
    }

    !token_is_one_of(
        first,
        &[
            "OK",
            "NO",
            "BAD",
            "PREAUTH",
            "BYE",
            "CAPABILITY",
            "ENABLED",
            "FLAGS",
            "SEARCH",
            "VANISHED",
        ],
    )
}

fn split_response_token(input: &[u8]) -> (&[u8], &[u8]) {
    let end = input
        .iter()
        .position(|byte| *byte == b' ')
        .unwrap_or(input.len());
    (&input[..end], &input[end..])
}

fn skip_spaces(mut input: &[u8]) -> &[u8] {
    while input.first() == Some(&b' ') {
        input = &input[1..];
    }
    input
}

fn token_is_one_of(token: &[u8], names: &[&str]) -> bool {
    names
        .iter()
        .any(|name| token.eq_ignore_ascii_case(name.as_bytes()))
}

#[derive(Debug, Clone, Copy)]
struct LiteralMarker {
    open_brace: usize,
    len: usize,
    literal8: bool,
}

fn literal_len_at_line_end(chunk: &[u8]) -> Result<Option<usize>> {
    Ok(literal_marker_at_line_end(chunk)?.map(|marker| marker.len))
}

fn literal_marker_at_line_end(chunk: &[u8]) -> Result<Option<LiteralMarker>> {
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
    let (digits, suffixed) = match inner.split_last() {
        Some((b'+' | b'-', rest)) => (rest, true),
        _ => (inner, false),
    };
    if suffixed {
        return Err(Error::Protocol(
            "literal length suffix is not valid in a server response".into(),
        ));
    }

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
    Ok(Some(LiteralMarker {
        open_brace,
        len: length,
        literal8: open_brace > 0 && line[open_brace - 1] == b'~',
    }))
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

async fn read_literal_streaming<H>(
    stream: &mut BufferedStream,
    literal_len: usize,
    literal8: bool,
    index: usize,
    handler: &mut H,
) -> Result<()>
where
    H: LiteralStreamHandler,
{
    let mut remaining = literal_len;
    let mut offset = 0_usize;
    let mut buffer = [0_u8; 8192];

    while remaining > 0 {
        let amount = remaining.min(buffer.len());
        let read = stream.read(&mut buffer[..amount]).await?;
        if read == 0 {
            return Err(Error::Protocol(
                "connection closed inside an IMAP literal".into(),
            ));
        }
        let bytes = &buffer[..read];
        if !literal8 && bytes.contains(&0) {
            return Err(Error::Protocol("NUL octet in ordinary literal".into()));
        }
        handler.chunk(LiteralChunk {
            index,
            offset,
            bytes,
        })?;
        offset += read;
        remaining -= read;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncWriteExt, duplex};

    async fn logical_response_from_bytes(bytes: &[u8]) -> Result<Vec<u8>> {
        let (client_side, mut server_side) = duplex(1024);
        server_side.write_all(bytes).await?;
        drop(server_side);

        let mut stream = BufStream::new(Box::new(client_side) as BoxedStream);
        read_logical_response(&mut stream).await
    }

    #[tokio::test]
    async fn status_text_ending_in_braced_digits_is_not_a_literal() {
        for wire in [
            b"A1 OK use the value {123}\r\n".as_slice(),
            b"* OK use the value {123}\r\n".as_slice(),
        ] {
            let response = logical_response_from_bytes(wire)
                .await
                .expect("status text must complete at CRLF");
            assert_eq!(response.as_slice(), wire);
        }
    }

    #[tokio::test]
    async fn status_text_ending_in_non_numeric_braces_is_not_rejected() {
        for wire in [
            b"A1 OK use the value {abc}\r\n".as_slice(),
            b"* NO use the value {abc}\r\n".as_slice(),
        ] {
            let response = logical_response_from_bytes(wire)
                .await
                .expect("braces in status text are not literal markers");
            assert_eq!(response.as_slice(), wire);
        }
    }

    #[tokio::test]
    async fn status_text_ending_in_suffixed_zero_braces_is_not_a_literal() {
        for wire in [
            b"A1 OK use the value {0+}\r\n".as_slice(),
            b"* BAD use the value {0-}\r\n".as_slice(),
        ] {
            let response = logical_response_from_bytes(wire)
                .await
                .expect("suffixes in status text are not literal markers");
            assert_eq!(response.as_slice(), wire);
        }
    }

    #[tokio::test]
    async fn continuation_text_with_braces_is_not_a_literal() {
        for wire in [b"+ use {123}\r\n".as_slice(), b"+ use {abc}\r\n".as_slice()] {
            let response = logical_response_from_bytes(wire)
                .await
                .expect("continuation text must complete at CRLF");
            assert_eq!(response.as_slice(), wire);
        }
    }

    #[tokio::test]
    async fn valid_literals_are_preserved_in_literal_capable_responses() {
        for wire in [
            b"* 1 FETCH (BODY[] {9}\r\nabc\x00\r\nxyz)\r\n".as_slice(),
            b"* X {3}\r\nabc {0}\r\n {2}\r\nde!\r\n".as_slice(),
            b"* 2 FETCH (BINARY[1] ~{3}\r\n\xff\x00x)\r\n".as_slice(),
            b"* ESEARCH (TAG {3}\r\nA01) UID MIN 2\r\n".as_slice(),
            b"* LIST () \"/\" {5}\r\nINBOX\r\n".as_slice(),
        ] {
            let response = logical_response_from_bytes(wire)
                .await
                .expect("valid literal response should be read completely");
            assert_eq!(response.as_slice(), wire);
        }
    }

    #[tokio::test]
    async fn server_literal_suffixes_are_rejected_before_payload_is_read() {
        for wire in [
            b"* X {3+}\r\nabc!\r\n".as_slice(),
            b"* X {3-}\r\nabc!\r\n".as_slice(),
        ] {
            let error = logical_response_from_bytes(wire)
                .await
                .expect_err("suffixed server literals must be rejected");
            match error {
                Error::Protocol(message) => assert!(message.contains("suffix")),
                error => panic!("expected protocol error, got {error:?}"),
            }
        }
    }

    #[tokio::test]
    async fn truncated_literals_are_rejected() {
        let error = logical_response_from_bytes(b"* 1 FETCH (BODY[] {5}\r\nabc")
            .await
            .expect_err("truncated literal must be rejected");
        assert!(matches!(error, Error::Protocol(_)));
    }

    #[tokio::test]
    async fn malformed_literal_markers_are_rejected_in_literal_capable_responses() {
        for wire in [
            b"* X {abc}\r\n".as_slice(),
            b"* X {}\r\n".as_slice(),
            b"* X {12\r\n".as_slice(),
            b"* X {12x\r\n".as_slice(),
        ] {
            let error = logical_response_from_bytes(wire)
                .await
                .expect_err("malformed literal marker must be rejected");
            assert!(matches!(error, Error::Protocol(_)));
        }
    }

    #[tokio::test]
    async fn untagged_data_without_literal_grammar_does_not_wait_for_braced_text() {
        for wire in [
            b"* CAPABILITY IMAP4rev2 {123}\r\n".as_slice(),
            b"* 1 EXISTS {123}\r\n".as_slice(),
        ] {
            let response = logical_response_from_bytes(wire)
                .await
                .expect("response types without literals must complete at CRLF");
            assert_eq!(response.as_slice(), wire);
        }
    }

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
