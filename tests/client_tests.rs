use imap_rs::client::{AppendMessage, AppendUid, AppendUidSet, CopyUid, ImapRevision};
use imap_rs::transport::{BoxedStream, BufferedStream, read_logical_response};
use imap_rs::{
    Charset, Client, ClientConfig, Error, FetchItem, Flag, IdField, IdParameters, ListReturnOption,
    ListSelectOption, ProtocolLimits, QResyncSelection, Quota, QuotaLimit, QuotaResource,
    QuotaResourceName, QuotaRoot, ResponseCode, SearchResponse, SequenceSet, SortCriterion,
    SortKey, Status, StatusItem, ThreadAlgorithm, ThreadBranch, UntaggedResponse, Vanished,
};
use pretty_assertions::assert_eq;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, BufStream, DuplexStream, ReadBuf, duplex};
use tokio::net::TcpListener;
use tokio::time::timeout;

const TEST_TIMEOUT: Duration = Duration::from_secs(2);

struct ChunkedReader<'a> {
    data: &'a [u8],
    position: usize,
    chunk_size: usize,
}

impl<'a> ChunkedReader<'a> {
    fn new(data: &'a [u8], chunk_size: usize) -> Self {
        Self {
            data,
            position: 0,
            chunk_size: chunk_size.max(1),
        }
    }
}

impl AsyncRead for ChunkedReader<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.position == self.data.len() || buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let amount = (self.data.len() - self.position)
            .min(self.chunk_size)
            .min(buffer.remaining());
        buffer.put_slice(&self.data[self.position..self.position + amount]);
        self.position += amount;
        Poll::Ready(Ok(()))
    }
}

struct PendingReader;

impl AsyncRead for PendingReader {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

fn thread_branch(members: &[u32], nested: Vec<ThreadBranch>) -> ThreadBranch {
    ThreadBranch {
        members: members.to_vec(),
        nested,
    }
}

fn client_pair() -> (Client, DuplexStream) {
    let (client_side, server_side) = duplex(64 * 1024);
    (
        Client::from_stream(Box::new(client_side) as BoxedStream),
        server_side,
    )
}

async fn client_pair_with_capabilities(capabilities: &str) -> (Client, DuplexStream) {
    let (client_side, mut server) = duplex(64 * 1024);
    server
        .write_all(format!("* OK [CAPABILITY {capabilities}] ready\r\n").as_bytes())
        .await
        .expect("failed to write capability greeting");
    let client = timeout(
        TEST_TIMEOUT,
        Client::from_stream_with_greeting(Box::new(client_side) as BoxedStream),
    )
    .await
    .expect("capability greeting timed out")
    .expect("capability greeting should be accepted");
    (client, server)
}

fn buffered_pair() -> (BufferedStream, DuplexStream) {
    let (client_side, server_side) = duplex(64 * 1024);
    (
        BufStream::new(Box::new(client_side) as BoxedStream),
        server_side,
    )
}

async fn logical_response_from_bytes(bytes: &[u8]) -> imap_rs::Result<Vec<u8>> {
    let (mut stream, mut server) = buffered_pair();
    server.write_all(bytes).await?;
    drop(server);
    timeout(TEST_TIMEOUT, read_logical_response(&mut stream))
        .await
        .map_err(|_| Error::Timeout("logical response read timed out".into()))?
}

async fn read_command<S>(server: &mut S) -> String
where
    S: AsyncRead + Unpin,
{
    let mut bytes = Vec::new();
    let mut byte = [0_u8; 1];

    loop {
        timeout(TEST_TIMEOUT, server.read_exact(&mut byte))
            .await
            .expect("timed out waiting for client command")
            .expect("failed to read client command");
        bytes.push(byte[0]);
        if bytes.ends_with(b"\r\n") {
            break;
        }
        assert!(bytes.len() < 8192, "client command exceeded test limit");
    }

    String::from_utf8(bytes).expect("client command was not UTF-8")
}

async fn expect_command<S>(server: &mut S, expected_args: &str) -> String
where
    S: AsyncRead + Unpin,
{
    let line = read_command(server).await;
    let line = line
        .strip_suffix("\r\n")
        .expect("command was not CRLF terminated");
    let (tag, args) = line.split_once(' ').expect("command did not contain a tag");
    assert!(!tag.is_empty(), "tag must not be empty");
    assert!(
        tag.bytes().all(|byte| byte.is_ascii_alphanumeric()),
        "tag '{tag}' is not alphanumeric"
    );
    assert_eq!(args, expected_args);
    tag.to_owned()
}

async fn no_client_bytes_arrive<S>(server: &mut S, wait: Duration) -> bool
where
    S: AsyncRead + Unpin,
{
    let mut byte = [0_u8; 1];
    match timeout(wait, server.read_exact(&mut byte)).await {
        Ok(Ok(_)) => false,
        Ok(Err(_)) | Err(_) => true,
    }
}

async fn read_wire_bytes<S>(server: &mut S, len: usize) -> Vec<u8>
where
    S: AsyncRead + Unpin,
{
    let mut bytes = vec![0_u8; len];
    timeout(TEST_TIMEOUT, server.read_exact(&mut bytes))
        .await
        .expect("timed out waiting for client wire bytes")
        .expect("failed to read client wire bytes");
    bytes
}

async fn execute_with_response(
    command: &str,
    response: impl FnOnce(&str) -> Vec<u8> + Send + 'static,
) -> (imap_rs::Result<imap_rs::CommandResult>, String) {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let command_line = read_command(&mut server).await;
        let tag = command_line
            .strip_suffix("\r\n")
            .and_then(|line| line.split_once(' '))
            .map(|(tag, _)| tag.to_owned())
            .expect("command did not contain a tag");
        server
            .write_all(&response(&tag))
            .await
            .expect("failed to write server response");
        command_line
    });

    let result = timeout(TEST_TIMEOUT, client.execute(command))
        .await
        .expect("client command timed out");
    let command_line = server_task.await.expect("server task panicked");
    (result, command_line)
}

#[tokio::test]
async fn greeting_constructor_accepts_ok_and_consumes_exactly_one_response() {
    let (client_side, mut server) = duplex(64 * 1024);
    server
        .write_all(b"* OK [CAPABILITY IMAP4rev2] ready\r\n* CAPABILITY IMAP4rev2 IDLE\r\n")
        .await
        .expect("failed to write greeting");

    let mut client = timeout(
        TEST_TIMEOUT,
        Client::from_stream_with_greeting(Box::new(client_side) as BoxedStream),
    )
    .await
    .expect("greeting read timed out")
    .expect("OK greeting should be accepted");
    assert!(!client.is_preauthenticated());
    assert_eq!(
        client.capability_snapshot().advertised(),
        &["IMAP4rev2".to_owned()]
    );
    assert_eq!(client.imap_revision(), ImapRevision::Rev2);
    assert!(client.capability_snapshot().supports_sasl_ir());
    assert!(!client.capability_snapshot().is_tls());

    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "NOOP").await;
        server
            .write_all(format!("{tag} OK noop complete\r\n").as_bytes())
            .await
            .expect("failed to write NOOP response");
    });

    let result = timeout(TEST_TIMEOUT, client.execute("NOOP"))
        .await
        .expect("NOOP timed out")
        .expect("NOOP should succeed");
    assert_eq!(
        result.responses,
        vec![UntaggedResponse::Capability(vec![
            "IMAP4rev2".into(),
            "IDLE".into()
        ])],
        "the second line must remain available instead of being consumed as part of the greeting"
    );
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn greeting_constructor_accepts_preauth_and_exposes_it() {
    let (client_side, mut server) = duplex(64 * 1024);
    server
        .write_all(b"* PREAUTH already authenticated\r\n")
        .await
        .expect("failed to write greeting");

    let client = timeout(
        TEST_TIMEOUT,
        Client::from_stream_with_greeting(Box::new(client_side) as BoxedStream),
    )
    .await
    .expect("greeting read timed out")
    .expect("PREAUTH greeting should be accepted");
    assert!(client.is_preauthenticated());
}

#[tokio::test]
async fn greeting_constructor_rejects_bye_unexpected_and_malformed_responses() {
    for wire in [
        b"* BYE service unavailable\r\n".as_slice(),
        b"* CAPABILITY IMAP4rev2\r\n".as_slice(),
        b"* NO not a greeting\r\n".as_slice(),
        b"not-a-valid-response\r\n".as_slice(),
    ] {
        let (client_side, mut server) = duplex(64 * 1024);
        server
            .write_all(wire)
            .await
            .expect("failed to write greeting candidate");
        drop(server);

        let result = timeout(
            TEST_TIMEOUT,
            Client::from_stream_with_greeting(Box::new(client_side) as BoxedStream),
        )
        .await
        .expect("greeting read timed out");
        let error = match result {
            Ok(_) => panic!("invalid greeting must be rejected"),
            Err(error) => error,
        };
        assert!(
            matches!(error, Error::Protocol(_) | Error::UnexpectedResponse(_)),
            "expected greeting error, got {error:?}"
        );
    }
}

#[tokio::test]
async fn from_stream_does_not_consume_a_scripted_greeting() {
    let (mut client, mut server) = client_pair();
    server
        .write_all(b"* OK scripted but not consumed\r\n")
        .await
        .expect("failed to write scripted greeting");

    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "NOOP").await;
        server
            .write_all(format!("{tag} OK complete\r\n").as_bytes())
            .await
            .expect("failed to write response");
    });

    let result = timeout(TEST_TIMEOUT, client.execute("NOOP"))
        .await
        .expect("NOOP timed out")
        .expect("NOOP should succeed");
    assert_eq!(
        result.responses,
        vec![UntaggedResponse::Status {
            status: Status::Ok,
            code: None,
            text: "scripted but not consumed".into()
        }]
    );
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn connect_plaintext_consumes_greeting_before_commands() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("failed to bind loopback listener");
    let port = listener
        .local_addr()
        .expect("listener must have a local address")
        .port();

    let server_task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept failed");
        socket
            .write_all(b"* PREAUTH local test\r\n")
            .await
            .expect("failed to write greeting");
        let tag = expect_command(&mut socket, "NOOP").await;
        socket
            .write_all(format!("{tag} OK complete\r\n").as_bytes())
            .await
            .expect("failed to write response");
    });

    let mut client = timeout(TEST_TIMEOUT, Client::connect_plaintext("127.0.0.1", port))
        .await
        .expect("connect timed out")
        .expect("plaintext connect should succeed");
    assert!(client.is_preauthenticated());
    timeout(TEST_TIMEOUT, client.noop())
        .await
        .expect("NOOP timed out")
        .expect("NOOP should succeed");
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn connect_starttls_waits_for_plaintext_greeting_before_command() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("failed to bind loopback listener");
    let port = listener
        .local_addr()
        .expect("listener must have a local address")
        .port();

    let server_task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept failed");
        let mut byte = [0_u8; 1];
        assert!(
            timeout(Duration::from_millis(100), socket.read_exact(&mut byte))
                .await
                .is_err(),
            "client sent bytes before receiving the plaintext greeting"
        );

        socket
            .write_all(b"* OK local test\r\n")
            .await
            .expect("failed to write greeting");
        let tag = expect_command(&mut socket, "CAPABILITY").await;
        socket
            .write_all(
                format!("* CAPABILITY IMAP4rev1 STARTTLS\r\n{tag} OK capabilities\r\n").as_bytes(),
            )
            .await
            .expect("failed to write CAPABILITY response");
        let tag = expect_command(&mut socket, "STARTTLS").await;
        socket
            .write_all(format!("{tag} NO starttls unavailable\r\n").as_bytes())
            .await
            .expect("failed to write STARTTLS rejection");
    });

    let result = timeout(TEST_TIMEOUT, Client::connect_starttls("127.0.0.1", port))
        .await
        .expect("connect_starttls timed out");
    let error = match result {
        Ok(_) => panic!("STARTTLS rejection must fail the connection"),
        Err(error) => error,
    };
    match error {
        Error::CommandFailed { status, text, .. } => {
            assert_eq!(status, "NO");
            assert_eq!(text, "starttls unavailable");
        }
        other => panic!("expected command failure, got {other:?}"),
    }
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn connect_starttls_does_not_accept_plaintext_injection_as_post_upgrade_greeting() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("failed to bind loopback listener");
    let port = listener
        .local_addr()
        .expect("listener must have a local address")
        .port();

    let server_task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept failed");
        socket
            .write_all(b"* OK local test\r\n")
            .await
            .expect("failed to write greeting");
        let tag = expect_command(&mut socket, "CAPABILITY").await;
        socket
            .write_all(
                format!("* CAPABILITY IMAP4rev1 STARTTLS\r\n{tag} OK capabilities\r\n").as_bytes(),
            )
            .await
            .expect("failed to write CAPABILITY response");
        let tag = expect_command(&mut socket, "STARTTLS").await;
        socket
            .write_all(
                format!("{tag} OK begin TLS\r\n* OK injected plaintext greeting\r\n").as_bytes(),
            )
            .await
            .expect("failed to write STARTTLS response");

        let mut byte = [0_u8; 1];
        timeout(TEST_TIMEOUT, socket.read_exact(&mut byte))
            .await
            .expect("client did not begin a TLS handshake")
            .expect("failed to read TLS handshake byte");
    });

    let result = timeout(TEST_TIMEOUT, Client::connect_starttls("127.0.0.1", port))
        .await
        .expect("connect_starttls timed out");
    assert!(
        result.is_err(),
        "plaintext injection after STARTTLS must not produce a successful plaintext connection"
    );
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn connect_starttls_uses_greeting_capability_without_capability_command() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("failed to bind loopback listener");
    let port = listener
        .local_addr()
        .expect("listener must have a local address")
        .port();

    let server_task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept failed");
        socket
            .write_all(b"* OK [CAPABILITY IMAP4rev1 STARTTLS] local test\r\n")
            .await
            .expect("failed to write greeting");
        let tag = expect_command(&mut socket, "STARTTLS").await;
        socket
            .write_all(format!("{tag} NO starttls unavailable\r\n").as_bytes())
            .await
            .expect("failed to write STARTTLS rejection");
    });

    let result = timeout(TEST_TIMEOUT, Client::connect_starttls("127.0.0.1", port))
        .await
        .expect("connect_starttls timed out");
    let error = match result {
        Ok(_) => panic!("STARTTLS rejection must fail the connection"),
        Err(error) => error,
    };
    assert!(matches!(error, Error::CommandFailed { .. }));
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn connect_starttls_rejects_preauth_before_sending_commands() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("failed to bind loopback listener");
    let port = listener
        .local_addr()
        .expect("listener must have a local address")
        .port();

    let server_task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept failed");
        socket
            .write_all(b"* PREAUTH already authenticated\r\n")
            .await
            .expect("failed to write greeting");
        no_client_bytes_arrive(&mut socket, Duration::from_millis(100)).await
    });

    let result = timeout(TEST_TIMEOUT, Client::connect_starttls("127.0.0.1", port))
        .await
        .expect("connect_starttls timed out");
    let error = match result {
        Ok(_) => panic!("PREAUTH must reject STARTTLS"),
        Err(error) => error,
    };
    assert!(matches!(error, Error::Protocol(_)));
    assert!(
        server_task.await.expect("server task panicked"),
        "client must not send CAPABILITY or STARTTLS after PREAUTH"
    );
}

#[tokio::test]
async fn connect_starttls_rejects_greeting_capabilities_without_starttls() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("failed to bind loopback listener");
    let port = listener
        .local_addr()
        .expect("listener must have a local address")
        .port();

    let server_task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept failed");
        socket
            .write_all(b"* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN] local test\r\n")
            .await
            .expect("failed to write greeting");
        no_client_bytes_arrive(&mut socket, Duration::from_millis(100)).await
    });

    let result = timeout(TEST_TIMEOUT, Client::connect_starttls("127.0.0.1", port))
        .await
        .expect("connect_starttls timed out");
    let error = match result {
        Ok(_) => panic!("missing STARTTLS capability must fail the connection"),
        Err(error) => error,
    };
    assert!(
        matches!(error, Error::Protocol(_)),
        "expected protocol error, got {error:?}"
    );
    assert!(
        server_task.await.expect("server task panicked"),
        "client must not attempt STARTTLS when the capability set omits it"
    );
}

#[tokio::test]
async fn connect_starttls_queries_capabilities_and_stops_when_starttls_is_absent() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("failed to bind loopback listener");
    let port = listener
        .local_addr()
        .expect("listener must have a local address")
        .port();

    let server_task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept failed");
        socket
            .write_all(b"* OK local test\r\n")
            .await
            .expect("failed to write greeting");
        let tag = expect_command(&mut socket, "CAPABILITY").await;
        socket
            .write_all(
                format!("* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\n{tag} OK capabilities\r\n")
                    .as_bytes(),
            )
            .await
            .expect("failed to write CAPABILITY response");
        no_client_bytes_arrive(&mut socket, Duration::from_millis(100)).await
    });

    let result = timeout(TEST_TIMEOUT, Client::connect_starttls("127.0.0.1", port))
        .await
        .expect("connect_starttls timed out");
    let error = match result {
        Ok(_) => panic!("missing STARTTLS capability must fail the connection"),
        Err(error) => error,
    };
    assert!(matches!(error, Error::Protocol(_)));
    assert!(
        server_task.await.expect("server task panicked"),
        "client must not send STARTTLS after a negative capability result"
    );
}

#[tokio::test]
async fn logical_response_reads_plain_crlf_response() {
    let response = logical_response_from_bytes(b"* OK ready\r\n")
        .await
        .expect("plain response should parse");
    assert_eq!(response, b"* OK ready\r\n");
}

#[tokio::test]
async fn logical_response_reads_binary_literal_and_remaining_line() {
    let wire = b"* 1 FETCH (BODY[] {9}\r\nabc\x00\r\nxyz)\r\n";
    let response = logical_response_from_bytes(wire)
        .await
        .expect("literal response should parse");
    assert_eq!(response, wire);
}

#[tokio::test]
async fn logical_response_reads_multiple_literals_including_empty_literal() {
    let wire = b"* X {3}\r\nabc {0}\r\n {2}\r\nde!\r\n";
    let response = logical_response_from_bytes(wire)
        .await
        .expect("multiple literals should parse");
    assert_eq!(response, wire);
}

#[tokio::test]
async fn logical_response_rejects_non_synchronizing_literal_markers_in_server_responses() {
    for marker in [b"{3+}".as_slice(), b"{3-}".as_slice()] {
        let mut wire = b"* X ".to_vec();
        wire.extend_from_slice(marker);
        wire.extend_from_slice(b"\r\nabc!\r\n");

        let error = logical_response_from_bytes(&wire)
            .await
            .expect_err("suffixed server literals must be rejected");
        assert!(
            matches!(error, Error::Protocol(_)),
            "expected protocol error, got {error:?}"
        );
    }
}

#[tokio::test]
async fn logical_response_rejects_malformed_literal_markers() {
    for wire in [
        b"* X {abc}\r\n".as_slice(),
        b"* X {}\r\n".as_slice(),
        b"* X {12\r\n".as_slice(),
        b"* X {12x\r\n".as_slice(),
        b"* X {+}\r\n".as_slice(),
    ] {
        let error = logical_response_from_bytes(wire)
            .await
            .expect_err("malformed literal marker must be rejected");
        assert!(
            matches!(error, Error::Protocol(_)),
            "expected protocol error, got {error:?}"
        );
    }
}

#[tokio::test]
async fn logical_response_rejects_truncated_literal() {
    let error = logical_response_from_bytes(b"* X {5}\r\nabc")
        .await
        .expect_err("truncated literal must be rejected");
    assert!(
        matches!(error, Error::Protocol(_)),
        "expected protocol error, got {error:?}"
    );
}

#[tokio::test]
async fn logical_response_rejects_bare_lf_and_truncated_lines() {
    for wire in [b"* OK bare LF\n".as_slice(), b"* OK truncated".as_slice()] {
        let error = logical_response_from_bytes(wire)
            .await
            .expect_err("invalid line ending must be rejected");
        assert!(
            matches!(error, Error::Protocol(_)),
            "expected protocol error, got {error:?}"
        );
    }
}

#[tokio::test]
async fn execute_serializes_command_and_preserves_tagged_result() {
    let (result, command_line) = execute_with_response("CAPABILITY", |tag| {
        format!(
            "* CAPABILITY IMAP4rev2 IDLE\r\n{tag} OK [CAPABILITY IMAP4rev2 AUTH=XOAUTH2] complete\r\n"
        )
        .into_bytes()
    })
    .await;

    let line = command_line
        .strip_suffix("\r\n")
        .expect("command must end in CRLF");
    let (tag, args) = line.split_once(' ').expect("command must contain a tag");
    assert!(!tag.is_empty());
    assert!(tag.bytes().all(|byte| byte.is_ascii_alphanumeric()));
    assert_eq!(args, "CAPABILITY");

    let result = result.expect("execute should succeed");
    assert_eq!(result.status, Status::Ok);
    assert_eq!(result.text, "complete");
    assert_eq!(
        result.code,
        Some(ResponseCode::Capability(vec![
            "IMAP4rev2".into(),
            "AUTH=XOAUTH2".into()
        ]))
    );
    assert_eq!(
        result.responses,
        vec![UntaggedResponse::Capability(vec![
            "IMAP4rev2".into(),
            "IDLE".into()
        ])]
    );
}

#[tokio::test]
async fn execute_rejects_a_mismatched_tagged_response() {
    let (result, _) =
        execute_with_response("NOOP", |_tag| b"Z999999 OK wrong tag\r\n".to_vec()).await;

    let error = result.expect_err("mismatched tagged response must be rejected");
    assert!(
        matches!(error, Error::Protocol(_)),
        "expected protocol error, got {error:?}"
    );
}

#[tokio::test]
async fn execute_preserves_negative_tagged_response_details() {
    let (result, _) = execute_with_response("NOOP", |tag| {
        format!("{tag} NO [ALERT] cannot noop now\r\n").into_bytes()
    })
    .await;

    let result = result.expect("low-level execute should expose tagged NO");
    assert_eq!(result.status, Status::No);
    assert_eq!(result.code, Some(ResponseCode::Alert));
    assert_eq!(result.text, "cannot noop now");
}

#[tokio::test]
async fn noop_turns_tagged_no_and_bad_into_command_errors() {
    for (tagged_status, expected) in [("NO", "NO"), ("BAD", "BAD")] {
        let (mut client, mut server) = client_pair();
        let server_task = tokio::spawn(async move {
            let tag = expect_command(&mut server, "NOOP").await;
            server
                .write_all(format!("{tag} {tagged_status} rejected\r\n").as_bytes())
                .await
                .expect("failed to write response");
        });

        let error = timeout(TEST_TIMEOUT, client.noop())
            .await
            .expect("noop timed out")
            .expect_err("noop should fail");
        match error {
            Error::CommandFailed { status, text, .. } => {
                assert_eq!(status, expected);
                assert_eq!(text, "rejected");
            }
            other => panic!("expected command failure, got {other:?}"),
        }
        server_task.await.expect("server task panicked");
    }
}

#[tokio::test]
async fn login_no_is_an_authentication_error() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "LOGIN \"user\" \"pass\"").await;
        server
            .write_all(format!("{tag} NO bad credentials\r\n").as_bytes())
            .await
            .expect("failed to write response");
    });

    let error = timeout(TEST_TIMEOUT, client.login("user", "pass"))
        .await
        .expect("login timed out")
        .expect_err("login should fail");
    match error {
        Error::AuthenticationFailed(text) => assert_eq!(text, "bad credentials"),
        other => panic!("expected authentication failure, got {other:?}"),
    }
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn login_is_rejected_locally_after_preauth() {
    let (client_side, mut server) = duplex(64 * 1024);
    server
        .write_all(b"* PREAUTH already authenticated\r\n")
        .await
        .expect("failed to write greeting");
    let mut client = timeout(
        TEST_TIMEOUT,
        Client::from_stream_with_greeting(Box::new(client_side) as BoxedStream),
    )
    .await
    .expect("greeting read timed out")
    .expect("PREAUTH greeting should be accepted");

    let error = timeout(TEST_TIMEOUT, client.login("user", "pass"))
        .await
        .expect("login timed out")
        .expect_err("LOGIN after PREAUTH must be rejected locally");
    assert!(matches!(error, Error::Protocol(_)));
    assert!(
        no_client_bytes_arrive(&mut server, Duration::from_millis(50)).await,
        "LOGIN bytes must not be sent after a PREAUTH greeting"
    );
}

#[tokio::test]
async fn unexpected_continuation_poisons_raw_command_execution() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let _tag = expect_command(&mut server, "NOOP").await;
        server
            .write_all(b"+ unexpected continuation\r\n")
            .await
            .expect("failed to write continuation");
        no_client_bytes_arrive(&mut server, Duration::from_millis(100)).await
    });

    let error = timeout(TEST_TIMEOUT, client.execute("NOOP"))
        .await
        .expect("execute timed out")
        .expect_err("unexpected continuation must fail the command");
    assert!(matches!(error, Error::UnexpectedResponse(_)));

    let error = timeout(TEST_TIMEOUT, client.execute("NOOP"))
        .await
        .expect("second execute timed out")
        .expect_err("a poisoned connection must reject later commands locally");
    assert!(matches!(error, Error::Protocol(_)));
    assert!(
        server_task.await.expect("server task panicked"),
        "no later command bytes may be interpreted as continuation data"
    );
}

#[tokio::test]
async fn authenticate_plain_without_sasl_ir_waits_for_continuation() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "AUTHENTICATE PLAIN").await;
        server
            .write_all(b"+ \r\n")
            .await
            .expect("failed to write continuation");
        let response = read_command(&mut server).await;
        assert_eq!(response, "AHVzZXIAcGFzcw==\r\n");
        server
            .write_all(format!("{tag} OK authenticated\r\n").as_bytes())
            .await
            .expect("failed to write response");
    });

    timeout(
        TEST_TIMEOUT,
        client.authenticate_plain(None, "user", "pass"),
    )
    .await
    .expect("authenticate timed out")
    .expect("authenticate should succeed");
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn authenticate_plain_uses_initial_response_when_sasl_ir_is_advertised() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "CAPABILITY").await;
        server
            .write_all(
                format!("* CAPABILITY IMAP4rev1 SASL-IR AUTH=PLAIN\r\n{tag} OK capabilities\r\n")
                    .as_bytes(),
            )
            .await
            .expect("failed to write CAPABILITY response");

        let tag = expect_command(&mut server, "AUTHENTICATE PLAIN AHVzZXIAcGFzcw==").await;
        server
            .write_all(format!("{tag} OK authenticated\r\n").as_bytes())
            .await
            .expect("failed to write AUTHENTICATE response");
    });

    timeout(TEST_TIMEOUT, client.capability())
        .await
        .expect("capability timed out")
        .expect("capability should succeed");
    assert!(client.capability_snapshot().supports_sasl_ir());
    timeout(
        TEST_TIMEOUT,
        client.authenticate_plain(None, "user", "pass"),
    )
    .await
    .expect("authenticate timed out")
    .expect("authenticate should succeed");
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn authenticate_plain_uses_initial_response_for_implicit_imap4rev2() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "CAPABILITY").await;
        server
            .write_all(
                format!("* CAPABILITY IMAP4rev2 AUTH=PLAIN\r\n{tag} OK capabilities\r\n")
                    .as_bytes(),
            )
            .await
            .expect("failed to write CAPABILITY response");

        let tag = expect_command(&mut server, "AUTHENTICATE PLAIN AHVzZXIAcGFzcw==").await;
        server
            .write_all(format!("{tag} OK authenticated\r\n").as_bytes())
            .await
            .expect("failed to write AUTHENTICATE response");
    });

    timeout(TEST_TIMEOUT, client.capability())
        .await
        .expect("capability timed out")
        .expect("capability should succeed");
    assert_eq!(client.imap_revision(), ImapRevision::Rev2);
    assert!(client.capability_snapshot().supports_sasl_ir());
    timeout(
        TEST_TIMEOUT,
        client.authenticate_plain(None, "user", "pass"),
    )
    .await
    .expect("authenticate timed out")
    .expect("authenticate should succeed");
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn enabling_imap4rev2_updates_authentication_initial_response_behavior() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "CAPABILITY").await;
        server
            .write_all(
                format!("* CAPABILITY IMAP4rev1 IMAP4rev2 AUTH=PLAIN\r\n{tag} OK capabilities\r\n")
                    .as_bytes(),
            )
            .await
            .expect("failed to write CAPABILITY response");

        let tag = expect_command(&mut server, "ENABLE IMAP4rev2").await;
        server
            .write_all(format!("* ENABLED IMAP4rev2\r\n{tag} OK enabled\r\n").as_bytes())
            .await
            .expect("failed to write ENABLE response");

        let tag = expect_command(&mut server, "AUTHENTICATE PLAIN AHVzZXIAcGFzcw==").await;
        server
            .write_all(format!("{tag} OK authenticated\r\n").as_bytes())
            .await
            .expect("failed to write AUTHENTICATE response");
    });

    timeout(TEST_TIMEOUT, client.capability())
        .await
        .expect("capability timed out")
        .expect("capability should succeed");
    assert_eq!(client.imap_revision(), ImapRevision::Rev1);
    assert!(!client.capability_snapshot().supports_sasl_ir());

    let enabled = timeout(TEST_TIMEOUT, client.enable_imap4rev2())
        .await
        .expect("enable timed out")
        .expect("enable should succeed");
    assert!(enabled);
    assert_eq!(client.imap_revision(), ImapRevision::Rev2);
    assert!(client.capability_snapshot().supports_sasl_ir());

    timeout(
        TEST_TIMEOUT,
        client.authenticate_plain(None, "user", "pass"),
    )
    .await
    .expect("authenticate timed out")
    .expect("authenticate should succeed");
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn failed_authentication_does_not_corrupt_the_next_command() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "AUTHENTICATE PLAIN").await;
        server
            .write_all(b"+ \r\n")
            .await
            .expect("failed to write continuation");
        let response = read_command(&mut server).await;
        assert_eq!(response, "AHVzZXIAcGFzcw==\r\n");
        server
            .write_all(format!("{tag} NO bad credentials\r\n").as_bytes())
            .await
            .expect("failed to write authentication failure");

        let tag = expect_command(&mut server, "NOOP").await;
        server
            .write_all(format!("{tag} OK noop complete\r\n").as_bytes())
            .await
            .expect("failed to write NOOP response");
    });

    let error = timeout(
        TEST_TIMEOUT,
        client.authenticate_plain(None, "user", "pass"),
    )
    .await
    .expect("authenticate timed out")
    .expect_err("authentication should fail");
    match error {
        Error::AuthenticationFailed(text) => assert_eq!(text, "bad credentials"),
        other => panic!("expected authentication failure, got {other:?}"),
    }
    timeout(TEST_TIMEOUT, client.noop())
        .await
        .expect("noop timed out")
        .expect("NOOP after failed authentication should succeed");
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn additional_authentication_challenge_is_cancelled_without_corrupting_next_command() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "AUTHENTICATE PLAIN").await;
        server
            .write_all(b"+ \r\n")
            .await
            .expect("failed to write continuation");
        let response = read_command(&mut server).await;
        assert_eq!(response, "AHVzZXIAcGFzcw==\r\n");

        server
            .write_all(b"+ zxVuZXhlY3RlZA==\r\n")
            .await
            .expect("failed to write additional challenge");
        let cancellation = read_command(&mut server).await;
        assert_eq!(cancellation, "*\r\n");
        server
            .write_all(format!("{tag} BAD authentication cancelled\r\n").as_bytes())
            .await
            .expect("failed to write cancellation completion");

        let tag = expect_command(&mut server, "NOOP").await;
        server
            .write_all(format!("{tag} OK noop complete\r\n").as_bytes())
            .await
            .expect("failed to write NOOP response");
    });

    let error = timeout(
        TEST_TIMEOUT,
        client.authenticate_plain(None, "user", "pass"),
    )
    .await
    .expect("authenticate timed out")
    .expect_err("additional challenge should fail the authentication exchange");
    assert!(
        matches!(error, Error::UnexpectedResponse(_)),
        "expected unexpected response error, got {error:?}"
    );
    timeout(TEST_TIMEOUT, client.noop())
        .await
        .expect("noop timed out")
        .expect("NOOP after cancellation should remain synchronized");
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn id_premature_tagged_ok_before_literal_payload_poisons_connection() {
    let (mut client, mut server) = client_pair();
    let literal_parameters = IdParameters::List(vec![IdField {
        name: b"name".to_vec(),
        value: Some(b"a\r\nb".to_vec()),
    }]);

    let server_task = tokio::spawn(async move {
        let command_line = read_command(&mut server).await;
        let tag = command_line
            .strip_suffix("\r\n")
            .and_then(|line| line.split_once(' '))
            .map(|(tag, _)| tag.to_owned())
            .expect("command did not contain a tag");
        server
            .write_all(format!("{tag} OK impossible premature completion\r\n").as_bytes())
            .await
            .expect("failed to write premature tagged completion");
    });

    let error = timeout(TEST_TIMEOUT, client.id(&literal_parameters))
        .await
        .expect("prematurely completed literal ID timed out")
        .expect_err("tagged OK before all literals must be unexpected");
    assert!(
        matches!(error, Error::UnexpectedResponse(_)),
        "expected unexpected response error, got {error:?}"
    );
    let error = client
        .noop()
        .await
        .expect_err("a desynchronizing premature completion must poison the connection");
    assert!(
        matches!(error, Error::Protocol(_)),
        "expected local protocol-state error, got {error:?}"
    );
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn capability_returns_untagged_capability_response() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "CAPABILITY").await;
        server
            .write_all(
                format!("* CAPABILITY IMAP4rev1 IMAP4rev2 IDLE\r\n{tag} OK done\r\n").as_bytes(),
            )
            .await
            .expect("failed to write response");
    });

    let capabilities = timeout(TEST_TIMEOUT, client.capability())
        .await
        .expect("capability timed out")
        .expect("capability should succeed");
    assert_eq!(capabilities, vec!["IMAP4rev1", "IMAP4rev2", "IDLE"]);
    assert_eq!(client.imap_revision(), ImapRevision::Rev1);
    assert!(client.supports_capability("idle"));
    assert!(!client.capability_snapshot().supports_sasl_ir());
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn id_sends_exact_command_and_returns_ordered_server_parameters() {
    let (mut client, mut server) = client_pair();
    let client_parameters = IdParameters::list(vec![
        IdField::new("name", "imap-rs").unwrap(),
        IdField::new("version", "0.1").unwrap(),
        IdField::nil_value("support-url").unwrap(),
    ])
    .unwrap();

    let server_task = tokio::spawn(async move {
        let tag = expect_command(
            &mut server,
            "ID (\"name\" \"imap-rs\" \"version\" \"0.1\" \"support-url\" NIL)",
        )
        .await;
        server
            .write_all(
                format!(
                    "* ID (\"version\" \"server-2\" \"name\" \"test-server\" \"empty\" \"\" \"support-url\" NIL)\r\n{tag} OK id complete\r\n"
                )
                .as_bytes(),
            )
            .await
            .expect("failed to write ID response");
    });

    let returned = timeout(TEST_TIMEOUT, client.id(&client_parameters))
        .await
        .expect("ID timed out")
        .expect("ID should succeed");
    assert_eq!(
        returned,
        Some(IdParameters::List(vec![
            IdField {
                name: b"version".to_vec(),
                value: Some(b"server-2".to_vec()),
            },
            IdField {
                name: b"name".to_vec(),
                value: Some(b"test-server".to_vec()),
            },
            IdField {
                name: b"empty".to_vec(),
                value: Some(vec![]),
            },
            IdField {
                name: b"support-url".to_vec(),
                value: None,
            },
        ])),
        "server field order, empty strings, and NIL values must round-trip"
    );
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn id_distinguishes_absent_response_nil_empty_list_and_preserves_metadata() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "ID NIL").await;
        server
            .write_all(format!("{tag} OK id complete\r\n").as_bytes())
            .await
            .expect("failed to write ID completion");

        let tag = expect_command(&mut server, "ID ()").await;
        server
            .write_all(format!("* ID NIL\r\n{tag} OK id complete\r\n").as_bytes())
            .await
            .expect("failed to write NIL ID response");

        let tag = expect_command(&mut server, "ID NIL").await;
        server
            .write_all(format!("* ID ()\r\n{tag} OK id complete\r\n").as_bytes())
            .await
            .expect("failed to write empty-list ID response");
    });

    let absent = timeout(TEST_TIMEOUT, client.id(&IdParameters::Nil))
        .await
        .expect("first ID timed out")
        .expect("first ID should succeed");
    assert_eq!(absent, None, "the untagged ID response is optional");

    let nil = timeout(
        TEST_TIMEOUT,
        client.id_detailed(&IdParameters::List(vec![])),
    )
    .await
    .expect("second ID timed out")
    .expect("second ID should succeed");
    assert_eq!(nil.value, Some(IdParameters::Nil));
    assert_eq!(
        nil.metadata.events(),
        &[UntaggedResponse::Id(IdParameters::Nil)],
        "detailed metadata must retain the exact ID response"
    );

    let empty = timeout(TEST_TIMEOUT, client.id(&IdParameters::Nil))
        .await
        .expect("third ID timed out")
        .expect("third ID should succeed");
    assert_eq!(empty, Some(IdParameters::List(vec![])));
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn id_uses_synchronizing_literal_continuations_and_preserves_response_bytes() {
    let (mut client, mut server) = client_pair();
    let field = vec![0xff];
    let value = b"a\r\nb".to_vec();
    let client_parameters = IdParameters::List(vec![IdField {
        name: field.clone(),
        value: Some(value.clone()),
    }]);

    let server_task = tokio::spawn(async move {
        let command_line = read_command(&mut server).await;
        let line = command_line
            .strip_suffix("\r\n")
            .expect("literal marker fragment was not CRLF terminated");
        let (tag, args) = line.split_once(' ').expect("command did not contain a tag");
        assert_eq!(args, "ID ({1}");
        let tag = tag.to_owned();

        assert!(
            no_client_bytes_arrive(&mut server, Duration::from_millis(25)).await,
            "client wrote the first literal payload before a continuation request"
        );
        server
            .write_all(b"+ ready for field\r\n")
            .await
            .expect("failed to write first continuation");
        let mut exact = [0_u8; 1];
        timeout(TEST_TIMEOUT, server.read_exact(&mut exact))
            .await
            .expect("timed out reading field literal")
            .expect("failed to read field literal");
        assert_eq!(&exact, b"\xff");

        let mut exact = [0_u8; 6];
        timeout(TEST_TIMEOUT, server.read_exact(&mut exact))
            .await
            .expect("timed out reading value literal marker")
            .expect("failed to read value literal marker");
        assert_eq!(&exact, b" {4}\r\n");

        assert!(
            no_client_bytes_arrive(&mut server, Duration::from_millis(25)).await,
            "client wrote the second literal payload before a continuation request"
        );
        server
            .write_all(b"+ ready for value\r\n")
            .await
            .expect("failed to write second continuation");
        let mut exact = [0_u8; 7];
        timeout(TEST_TIMEOUT, server.read_exact(&mut exact))
            .await
            .expect("timed out reading value literal")
            .expect("failed to read value literal");
        assert_eq!(&exact, b"a\r\nb)\r\n");

        let mut response = b"* ID ({2}\r\n".to_vec();
        response.extend_from_slice(&[0xff, b'a']);
        response.extend_from_slice(b" NIL)\r\n");
        response.extend_from_slice(format!("{tag} OK id complete\r\n").as_bytes());
        server
            .write_all(&response)
            .await
            .expect("failed to write ID response");
    });

    let returned = timeout(TEST_TIMEOUT, client.id(&client_parameters))
        .await
        .expect("literal ID timed out")
        .expect("literal ID should succeed");
    assert_eq!(
        returned,
        Some(IdParameters::List(vec![IdField {
            name: vec![0xff, b'a'],
            value: None,
        }]))
    );
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn id_validates_before_writing_and_literal_rejection_stops_before_payload() {
    let (mut client, mut server) = client_pair();
    let duplicate = IdParameters::List(vec![
        IdField::new("name", "one").unwrap(),
        IdField::new("NAME", "two").unwrap(),
    ]);
    let error = client
        .id(&duplicate)
        .await
        .expect_err("duplicate ID fields must be rejected");
    assert!(matches!(error, Error::InvalidInput(_)));
    assert!(
        no_client_bytes_arrive(&mut server, Duration::from_millis(25)).await,
        "invalid ID input must not write any command bytes"
    );

    let literal_parameters = IdParameters::List(vec![IdField {
        name: b"name".to_vec(),
        value: Some(b"a\r\nb".to_vec()),
    }]);
    let server_task = tokio::spawn(async move {
        let command_line = read_command(&mut server).await;
        let tag = command_line
            .strip_suffix("\r\n")
            .and_then(|line| line.split_once(' '))
            .map(|(tag, _)| tag.to_owned())
            .expect("command did not contain a tag");
        server
            .write_all(format!("{tag} BAD invalid id literal\r\n").as_bytes())
            .await
            .expect("failed to write BAD completion");
    });

    let error = timeout(TEST_TIMEOUT, client.id(&literal_parameters))
        .await
        .expect("rejected literal ID timed out")
        .expect_err("tagged BAD must fail the ID command");
    assert!(
        matches!(
            error,
            Error::CommandFailed { ref status, .. } if status == "BAD"
        ),
        "expected BAD command failure, got {error:?}"
    );
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn list_status_and_search_convert_untagged_responses() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "LIST \"\" \"*\"").await;
        server
            .write_all(
                format!("* LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n{tag} OK list done\r\n")
                    .as_bytes(),
            )
            .await
            .expect("failed to write LIST response");

        let tag = expect_command(&mut server, "STATUS \"INBOX\" (MESSAGES UNSEEN)").await;
        server
            .write_all(
                format!("* STATUS \"INBOX\" (MESSAGES 9 UNSEEN 3)\r\n{tag} OK status done\r\n")
                    .as_bytes(),
            )
            .await
            .expect("failed to write STATUS response");

        let tag = expect_command(&mut server, "UID SEARCH ALL").await;
        server
            .write_all(format!("* SEARCH 2 4 9\r\n{tag} OK search done\r\n").as_bytes())
            .await
            .expect("failed to write SEARCH response");
    });

    let mailboxes = timeout(TEST_TIMEOUT, client.list("", "*"))
        .await
        .expect("list timed out")
        .expect("list should succeed");
    assert_eq!(mailboxes.len(), 1);
    assert_eq!(mailboxes[0].attributes, vec!["\\HasNoChildren"]);
    assert_eq!(mailboxes[0].delimiter, Some('/'));
    assert_eq!(mailboxes[0].name, "INBOX");

    let status = timeout(
        TEST_TIMEOUT,
        client.status("INBOX", &[StatusItem::Messages, StatusItem::Unseen]),
    )
    .await
    .expect("status timed out")
    .expect("status should succeed");
    assert_eq!(status.messages, Some(9));
    assert_eq!(status.unseen, Some(3));

    let uids = timeout(TEST_TIMEOUT, client.uid_search("ALL"))
        .await
        .expect("uid_search timed out")
        .expect("uid_search should succeed");
    assert_eq!(uids, vec![2, 4, 9]);
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn list_extended_serializes_options_and_preserves_status_events() {
    let (mut client, mut server) = client_pair();
    let selection = [
        ListSelectOption::Subscribed,
        ListSelectOption::RecursiveMatch,
    ];
    let returns = [
        ListReturnOption::Subscribed,
        ListReturnOption::Children,
        ListReturnOption::Status(vec![StatusItem::Messages, StatusItem::Unseen]),
    ];
    let expected_command = "LIST (SUBSCRIBED RECURSIVEMATCH) \"\" (\"INBOX\" \"Archive/%\") RETURN (SUBSCRIBED CHILDREN STATUS (MESSAGES UNSEEN))";

    let server_task = tokio::spawn(async move {
        for _ in 0..2 {
            let tag = expect_command(&mut server, expected_command).await;
            server
                .write_all(
                    format!(
                        "* LIST (\\Subscribed \\HasChildren) \"/\" \"INBOX\" (CHILDINFO (\"SUBSCRIBED\"))\r\n* STATUS \"INBOX\" (MESSAGES 4 UNSEEN 1)\r\n{tag} OK list extended done\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .expect("failed to write extended LIST responses");
        }
    });

    let mailboxes = timeout(
        TEST_TIMEOUT,
        client.list_extended(&selection, "", &["INBOX", "Archive/%"], &returns),
    )
    .await
    .expect("extended list timed out")
    .expect("extended list should succeed");
    assert_eq!(mailboxes.len(), 1);
    assert_eq!(mailboxes[0].name, "INBOX");
    assert_eq!(mailboxes[0].extended.len(), 1);

    let operation = timeout(
        TEST_TIMEOUT,
        client.list_extended_detailed(&selection, "", &["INBOX", "Archive/%"], &returns),
    )
    .await
    .expect("detailed extended list timed out")
    .expect("detailed extended list should succeed");
    assert_eq!(operation.value.len(), 1);
    assert_eq!(operation.metadata.events().len(), 2);
    assert!(matches!(
        &operation.metadata.events()[1],
        UntaggedResponse::MailboxStatus(status)
            if status.messages == Some(4) && status.unseen == Some(1)
    ));
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn sort_and_uid_sort_use_exact_wire_commands_and_preserve_modseq() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "SORT (SUBJECT REVERSE DATE) UTF-8 UNSEEN").await;
        server
            .write_all(
                format!("* SORT 2 3 6 (MODSEQ 999)\r\n{tag} OK sort complete\r\n").as_bytes(),
            )
            .await
            .expect("failed to write SORT response");

        let tag = expect_command(&mut server, "UID SORT (ARRIVAL) US-ASCII UID 1:*").await;
        server
            .write_all(format!("* SORT 12 9\r\n{tag} OK uid sort complete\r\n").as_bytes())
            .await
            .expect("failed to write UID SORT response");
    });

    let utf8 = Charset::new("UTF-8").unwrap();
    let ascii = Charset::new("US-ASCII").unwrap();
    let operation = timeout(
        TEST_TIMEOUT,
        client.sort_detailed(
            &[
                SortCriterion::ascending(SortKey::Subject),
                SortCriterion::descending(SortKey::Date),
            ],
            &utf8,
            "UNSEEN",
        ),
    )
    .await
    .expect("sort timed out")
    .expect("sort should succeed");
    assert_eq!(operation.value.numbers, vec![2, 3, 6]);
    assert_eq!(operation.value.modseq, Some(999));
    assert!(matches!(
        operation.metadata.events(),
        [UntaggedResponse::Sort(sort)] if sort.numbers == vec![2, 3, 6] && sort.modseq == Some(999)
    ));

    let uids = timeout(
        TEST_TIMEOUT,
        client.uid_sort(
            &[SortCriterion::ascending(SortKey::Arrival)],
            &ascii,
            "UID 1:*",
        ),
    )
    .await
    .expect("uid_sort timed out")
    .expect("uid_sort should succeed");
    assert_eq!(uids.numbers, vec![12, 9]);
    assert_eq!(uids.modseq, None);
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn thread_and_uid_thread_convert_wire_results_and_preserve_events() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "THREAD ORDEREDSUBJECT US-ASCII TEXT \"gewp\"").await;
        server
            .write_all(format!("* THREAD\r\n{tag} OK thread complete\r\n").as_bytes())
            .await
            .expect("failed to write empty THREAD response");

        let tag = expect_command(&mut server, "UID THREAD REFERENCES UTF-8 UID 1:*").await;
        server
            .write_all(
                format!("* THREAD (2)(3 6 (4 23)(44 7 96))\r\n{tag} OK uid thread complete\r\n")
                    .as_bytes(),
            )
            .await
            .expect("failed to write UID THREAD response");
    });

    let utf8 = Charset::new("UTF-8").unwrap();
    let ascii = Charset::new("US-ASCII").unwrap();
    let empty = timeout(
        TEST_TIMEOUT,
        client.thread(&ThreadAlgorithm::OrderedSubject, &ascii, "TEXT \"gewp\""),
    )
    .await
    .expect("thread timed out")
    .expect("empty THREAD result should succeed");
    assert_eq!(empty, Vec::new());

    let operation = timeout(
        TEST_TIMEOUT,
        client.uid_thread_detailed(&ThreadAlgorithm::References, &utf8, "UID 1:*"),
    )
    .await
    .expect("uid_thread timed out")
    .expect("uid_thread should succeed");
    let expected = vec![
        thread_branch(&[2], vec![]),
        thread_branch(
            &[3, 6],
            vec![
                thread_branch(&[4, 23], vec![]),
                thread_branch(&[44, 7, 96], vec![]),
            ],
        ),
    ];
    assert_eq!(operation.value, expected);
    assert!(matches!(
        operation.metadata.events(),
        [UntaggedResponse::Thread(threads)] if threads == &operation.value
    ));
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn sort_and_thread_reject_success_without_result_response() {
    let utf8 = Charset::new("UTF-8").unwrap();

    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "SORT (DATE) UTF-8 ALL").await;
        server
            .write_all(format!("{tag} OK missing sort response\r\n").as_bytes())
            .await
            .expect("failed to write missing-response SORT result");
    });
    let error = timeout(
        TEST_TIMEOUT,
        client.sort(&[SortCriterion::ascending(SortKey::Date)], &utf8, "ALL"),
    )
    .await
    .expect("sort timed out")
    .expect_err("SORT without its untagged result must be an error");
    assert!(matches!(
        error,
        Error::UnexpectedResponse(message) if message.contains("SORT")
    ));
    server_task.await.expect("server task panicked");

    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "THREAD REFERENCES UTF-8 ALL").await;
        server
            .write_all(format!("{tag} OK missing thread response\r\n").as_bytes())
            .await
            .expect("failed to write missing-response THREAD result");
    });
    let error = timeout(
        TEST_TIMEOUT,
        client.thread(&ThreadAlgorithm::References, &utf8, "ALL"),
    )
    .await
    .expect("thread timed out")
    .expect_err("THREAD without its untagged result must be an error");
    assert!(matches!(
        error,
        Error::UnexpectedResponse(message) if message.contains("THREAD")
    ));
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn get_quota_returns_typed_resources_and_detailed_metadata() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        for _ in 0..2 {
            let tag = expect_command(&mut server, "GETQUOTA \"\"").await;
            server
                .write_all(
                    format!(
                        "* 8 EXISTS\r\n* QUOTA \"\" (STORAGE 10 512 MESSAGE 4 100 X-Vendor_Res 1 2)\r\n{tag} OK quota complete\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .expect("failed to write QUOTA response");
        }
    });

    let quota = timeout(TEST_TIMEOUT, client.get_quota(""))
        .await
        .expect("get_quota timed out")
        .expect("get_quota should succeed");
    assert_eq!(quota.root, "");
    assert_eq!(
        quota.resources,
        vec![
            QuotaResource {
                name: QuotaResourceName::Storage,
                usage: 10,
                limit: 512,
            },
            QuotaResource {
                name: QuotaResourceName::Message,
                usage: 4,
                limit: 100,
            },
            QuotaResource {
                name: QuotaResourceName::Extension("X-Vendor_Res".to_owned()),
                usage: 1,
                limit: 2,
            },
        ]
    );

    let operation = timeout(TEST_TIMEOUT, client.get_quota_detailed(""))
        .await
        .expect("get_quota_detailed timed out")
        .expect("get_quota_detailed should succeed");
    assert_eq!(operation.value, quota);
    assert_eq!(operation.metadata.status, Status::Ok);
    assert_eq!(operation.metadata.events().len(), 2);
    assert_eq!(operation.metadata.events()[0], UntaggedResponse::Exists(8));
    assert_eq!(
        operation.metadata.events()[1],
        UntaggedResponse::Quota(operation.value.clone())
    );
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn get_quota_root_preserves_multiple_and_empty_roots() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "GETQUOTAROOT \"INBOX\"").await;
        server
            .write_all(
                format!(
                    "* QUOTAROOT INBOX \"\" \"#user/alice\"\r\n* QUOTA \"\" ()\r\n* QUOTA \"#user/alice\" (STORAGE 104 10923847 MESSAGE 42 1000)\r\n{tag} OK quotaroot complete\r\n"
                )
                .as_bytes(),
            )
            .await
            .expect("failed to write GETQUOTAROOT responses");

        let tag = expect_command(&mut server, "GETQUOTAROOT \"INBOX\"").await;
        server
            .write_all(format!("* QUOTAROOT INBOX\r\n{tag} OK quotaroot complete\r\n").as_bytes())
            .await
            .expect("failed to write empty GETQUOTAROOT response");
    });

    let mailbox_quotas = timeout(TEST_TIMEOUT, client.get_quota_root("INBOX"))
        .await
        .expect("get_quota_root timed out")
        .expect("get_quota_root should succeed");
    assert_eq!(mailbox_quotas.mailbox, "INBOX");
    assert_eq!(
        mailbox_quotas.roots,
        vec![String::new(), "#user/alice".to_owned()]
    );
    assert_eq!(mailbox_quotas.quotas.len(), 2);
    assert!(mailbox_quotas.quotas[0].resources.is_empty());
    let alice = mailbox_quotas
        .quota_for_root("#user/alice")
        .expect("missing alice quota");
    assert_eq!(
        alice.resources,
        vec![
            QuotaResource {
                name: QuotaResourceName::Storage,
                usage: 104,
                limit: 10_923_847,
            },
            QuotaResource {
                name: QuotaResourceName::Message,
                usage: 42,
                limit: 1000,
            },
        ]
    );

    let empty = timeout(TEST_TIMEOUT, client.get_quota_root_detailed("INBOX"))
        .await
        .expect("get_quota_root_detailed timed out")
        .expect("get_quota_root_detailed should succeed");
    assert_eq!(empty.value.mailbox, "INBOX");
    assert!(empty.value.roots.is_empty());
    assert!(empty.value.quotas.is_empty());
    assert_eq!(
        empty.metadata.events(),
        &[UntaggedResponse::QuotaRoot(QuotaRoot {
            mailbox: "INBOX".to_owned(),
            roots: vec![],
        })]
    );
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn set_quota_serializes_limits_and_preserves_returned_quota_metadata() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        for with_quota_response in [false, true] {
            let tag = expect_command(
                &mut server,
                "SETQUOTA \"#user/alice\" (STORAGE 510 MESSAGE 1000)",
            )
            .await;
            if with_quota_response {
                server
                    .write_all(
                        format!(
                            "* QUOTA \"#user/alice\" (STORAGE 58 512)\r\n{tag} OK rounded quota\r\n"
                        )
                        .as_bytes(),
                    )
                    .await
                    .expect("failed to write SETQUOTA response");
            } else {
                server
                    .write_all(format!("{tag} OK quota set\r\n").as_bytes())
                    .await
                    .expect("failed to write SETQUOTA completion");
            }
        }
    });

    let limits = [
        QuotaLimit::new(QuotaResourceName::Storage, 510).unwrap(),
        QuotaLimit::new(QuotaResourceName::Message, 1000).unwrap(),
    ];
    let simple = timeout(TEST_TIMEOUT, client.set_quota("#user/alice", &limits))
        .await
        .expect("set_quota timed out")
        .expect("set_quota should succeed");
    assert!(simple.is_empty());

    let detailed = timeout(
        TEST_TIMEOUT,
        client.set_quota_detailed("#user/alice", &limits),
    )
    .await
    .expect("set_quota_detailed timed out")
    .expect("set_quota_detailed should succeed");
    assert_eq!(detailed.value.len(), 1);
    assert_eq!(
        detailed.value[0],
        Quota {
            root: "#user/alice".to_owned(),
            resources: vec![QuotaResource {
                name: QuotaResourceName::Storage,
                usage: 58,
                limit: 512,
            }],
        }
    );
    assert_eq!(detailed.metadata.text, "rounded quota");
    assert_eq!(
        detailed.metadata.events(),
        &[UntaggedResponse::Quota(detailed.value[0].clone())]
    );
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn quota_commands_error_when_required_responses_are_missing() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "GETQUOTA \"root\"").await;
        server
            .write_all(format!("{tag} OK no quota data\r\n").as_bytes())
            .await
            .expect("failed to write GETQUOTA completion");

        let tag = expect_command(&mut server, "GETQUOTAROOT \"INBOX\"").await;
        server
            .write_all(format!("{tag} OK no quotaroot data\r\n").as_bytes())
            .await
            .expect("failed to write GETQUOTAROOT completion");
    });

    let error = timeout(TEST_TIMEOUT, client.get_quota("root"))
        .await
        .expect("get_quota timed out")
        .expect_err("GETQUOTA without QUOTA data must fail");
    assert!(matches!(error, Error::UnexpectedResponse(_)));

    let error = timeout(TEST_TIMEOUT, client.get_quota_root("INBOX"))
        .await
        .expect("get_quota_root timed out")
        .expect_err("GETQUOTAROOT without QUOTAROOT data must fail");
    assert!(matches!(error, Error::UnexpectedResponse(_)));
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn copy_and_move_are_serialized_in_order() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "COPY 1:4 \"Archive\"").await;
        server
            .write_all(format!("{tag} OK copied\r\n").as_bytes())
            .await
            .expect("failed to write COPY response");

        let tag = expect_command(&mut server, "MOVE 1:4 \"Archive\"").await;
        server
            .write_all(format!("{tag} OK moved\r\n").as_bytes())
            .await
            .expect("failed to write MOVE response");
    });

    let sequence = SequenceSet::parse("1:4").expect("valid sequence set");
    timeout(TEST_TIMEOUT, client.copy(&sequence, "Archive"))
        .await
        .expect("copy timed out")
        .expect("copy should succeed");
    timeout(TEST_TIMEOUT, client.move_messages(&sequence, "Archive"))
        .await
        .expect("move timed out")
        .expect("move should succeed");
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn select_collects_mailbox_state_from_untagged_data_and_codes() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "SELECT \"INBOX\"").await;
        let response = format!(
            "* FLAGS (\\Answered \\Seen)\r\n* 7 EXISTS\r\n* 2 RECENT\r\n* OK [UIDNEXT 91] next\r\n* OK [UIDVALIDITY 77] validity\r\n* OK [UNSEEN 4] unseen\r\n{tag} OK [READ-WRITE] selected\r\n"
        );
        server
            .write_all(response.as_bytes())
            .await
            .expect("failed to write response");
    });

    let status = timeout(TEST_TIMEOUT, client.select("INBOX"))
        .await
        .expect("select timed out")
        .expect("select should succeed");
    assert_eq!(status.messages, Some(7));
    assert_eq!(status.recent, Some(2));
    assert_eq!(status.uid_next, Some(91));
    assert_eq!(status.uid_validity, Some(77));
    assert_eq!(status.unseen, Some(4));
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn fetch_returns_fetch_responses_with_literal_body_data() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "FETCH 1 (UID FLAGS BODY.PEEK[])").await;
        let mut response = "* 1 FETCH (UID 42 FLAGS (\\Seen) BODY[] {5}\r\n".to_string();
        response.push_str("hello)\r\n");
        response.push_str(&format!("{tag} OK fetched\r\n"));
        server
            .write_all(response.as_bytes())
            .await
            .expect("failed to write response");
    });

    let sequence = SequenceSet::parse("1").expect("valid sequence set");
    let fetched = timeout(
        TEST_TIMEOUT,
        client.fetch(&sequence, "(UID FLAGS BODY.PEEK[])"),
    )
    .await
    .expect("fetch timed out")
    .expect("fetch should succeed");

    assert_eq!(fetched.len(), 1);
    assert_eq!(fetched[0].sequence_number, 1);
    assert!(fetched[0].items.contains(&FetchItem::Uid(42)));
    assert!(
        fetched[0]
            .items
            .contains(&FetchItem::Flags(vec![Flag::Seen]))
    );
    assert!(fetched[0].items.contains(&FetchItem::Body {
        section: None,
        data: Some(b"hello".to_vec())
    }));
    server_task.await.expect("server task panicked");
}

type OwnedFetchChunk = (u32, String, bool, usize, usize, Vec<u8>);

async fn receive_owned_chunk(
    receiver: &mut std::sync::mpsc::Receiver<OwnedFetchChunk>,
) -> Option<OwnedFetchChunk> {
    let started = std::time::Instant::now();
    loop {
        match receiver.try_recv() {
            Ok(chunk) => return Some(chunk),
            Err(std::sync::mpsc::TryRecvError::Disconnected) => return None,
            Err(std::sync::mpsc::TryRecvError::Empty) => {
                if started.elapsed() > TEST_TIMEOUT {
                    return None;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
    }
}

#[tokio::test]
async fn streaming_fetch_delivers_large_body_chunks_before_completion() {
    let payload: Vec<u8> = (0..20_000).map(|index| ((index % 255) + 1) as u8).collect();
    let first_len = 5_000;
    let (mut client_side, mut server) = client_pair();
    client_side
        .set_protocol_limits(ProtocolLimits::new(1024, 1000).expect("valid test protocol limits"));
    let (chunk_tx, mut chunk_rx) = std::sync::mpsc::channel::<OwnedFetchChunk>();
    let release = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let server_release = std::sync::Arc::clone(&release);

    let server_payload = payload.clone();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "FETCH 1 (UID BODY.PEEK[])").await;
        server
            .write_all(
                format!("* 1 FETCH (UID 42 BODY[] {{{}}}\r\n", server_payload.len()).as_bytes(),
            )
            .await
            .expect("failed to write FETCH header");
        server
            .write_all(&server_payload[..first_len])
            .await
            .expect("failed to write first payload part");
        while !server_release.load(std::sync::atomic::Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        server
            .write_all(&server_payload[first_len..])
            .await
            .expect("failed to write remaining payload");
        server
            .write_all(format!(")\r\n{tag} OK fetched\r\n").as_bytes())
            .await
            .expect("failed to write FETCH completion");
    });

    let client_task = tokio::spawn(async move {
        let sequence = SequenceSet::parse("1").expect("valid sequence set");
        client_side
            .fetch_streaming(&sequence, "(UID BODY.PEEK[])", move |chunk| {
                let owned = (
                    chunk.sequence_number,
                    chunk.item,
                    chunk.literal8,
                    chunk.declared_len,
                    chunk.offset,
                    chunk.bytes.to_vec(),
                );
                chunk_tx
                    .send(owned)
                    .map_err(|_| Error::InvalidInput("chunk receiver closed".into()))?;
                Ok(())
            })
            .await
    });

    let first_chunk = receive_owned_chunk(&mut chunk_rx)
        .await
        .expect("timed out waiting for an early streaming chunk");
    assert_eq!(first_chunk.0, 1);
    assert_eq!(first_chunk.1, "BODY[]");
    assert!(!first_chunk.2);
    assert_eq!(first_chunk.3, payload.len());
    assert_eq!(first_chunk.4, 0);
    assert!(!first_chunk.5.is_empty());
    release.store(true, std::sync::atomic::Ordering::SeqCst);

    let mut streamed = first_chunk.5;
    while let Some(chunk) = receive_owned_chunk(&mut chunk_rx).await {
        assert_eq!(chunk.4, streamed.len());
        streamed.extend_from_slice(&chunk.5);
        if streamed.len() == payload.len() {
            break;
        }
    }

    let fetched = timeout(TEST_TIMEOUT, async {
        client_task
            .await
            .expect("streaming fetch client task panicked")
    })
    .await
    .expect("streaming fetch timed out")
    .expect("streaming fetch should succeed");
    assert_eq!(streamed, payload);
    assert_eq!(fetched.len(), 1);
    assert!(fetched[0].items.contains(&FetchItem::Uid(42)));
    assert!(fetched[0].items.contains(&FetchItem::Body {
        section: None,
        data: Some(Vec::new()),
    }));
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn streaming_fetch_handles_multiple_literals_sections_partials_and_literal8() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "FETCH 1 (UID BODY.PEEK[1] BINARY.PEEK[2])").await;
        let mut response =
            b"* 1 FETCH (UID 9 BODY[1] {5}\r\nhello BINARY[2] ~{4}\r\na\0bc)\r\n".to_vec();
        response.extend_from_slice(format!("{tag} OK fetched\r\n").as_bytes());
        server
            .write_all(&response)
            .await
            .expect("failed to write response");
    });

    let sequence = SequenceSet::parse("1").expect("valid sequence set");
    let mut chunks = Vec::new();
    let fetched = timeout(
        TEST_TIMEOUT,
        client.fetch_streaming(&sequence, "(UID BODY.PEEK[1] BINARY.PEEK[2])", |chunk| {
            chunks.push((
                chunk.item.clone(),
                chunk.literal8,
                chunk.offset,
                chunk.bytes.to_vec(),
            ));
            Ok(())
        }),
    )
    .await
    .expect("streaming fetch timed out")
    .expect("streaming fetch should succeed");

    assert_eq!(
        chunks,
        vec![
            ("BODY[1]".to_owned(), false, 0, b"hello".to_vec()),
            ("BINARY[2]".to_owned(), true, 0, b"a\0bc".to_vec()),
        ]
    );
    assert!(fetched[0].items.contains(&FetchItem::Body {
        section: Some("1".to_owned()),
        data: Some(Vec::new()),
    }));
    assert!(fetched[0].items.contains(&FetchItem::Binary {
        section: Some("2".to_owned()),
        data: Some(Vec::new()),
    }));
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn streaming_fetch_preserves_sections_partials_and_inline_literals() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(
            &mut server,
            "FETCH 1 (BODY.PEEK[HEADER.FIELDS (DATE FROM)] BODY.PEEK[1]<0.4> X-FOO)",
        )
        .await;
        let mut response = b"* 1 FETCH (BODY[HEADER.FIELDS (DATE FROM)] {4}\r\nhdrs BODY[1]<0> {4}\r\npart X-FOO {4}\r\nabcd)\r\n".to_vec();
        response.extend_from_slice(format!("{tag} OK fetched\r\n").as_bytes());
        server
            .write_all(&response)
            .await
            .expect("failed to write response");
    });

    let sequence = SequenceSet::parse("1").expect("valid sequence set");
    let mut chunks = Vec::new();
    let fetched = timeout(
        TEST_TIMEOUT,
        client.fetch_streaming(
            &sequence,
            "(BODY.PEEK[HEADER.FIELDS (DATE FROM)] BODY.PEEK[1]<0.4> X-FOO)",
            |chunk| {
                chunks.push((chunk.item.clone(), chunk.bytes.to_vec()));
                Ok(())
            },
        ),
    )
    .await
    .expect("streaming fetch timed out")
    .expect("streaming fetch should succeed");

    assert_eq!(
        chunks,
        vec![
            (
                "BODY[HEADER.FIELDS (DATE FROM)]".to_owned(),
                b"hdrs".to_vec()
            ),
            ("BODY[1]<0>".to_owned(), b"part".to_vec()),
        ]
    );
    let items = &fetched[0].items;
    assert!(items.iter().any(|item| matches!(
        item,
        FetchItem::Partial { item: inner, partial }
            if partial.origin == 0
                && matches!(inner.as_ref(), FetchItem::Body { section: Some(section), data: Some(data) } if section == "1" && data.is_empty())
    )));
    assert!(items.iter().any(|item| matches!(
        item,
        FetchItem::Raw { name, value }
            if name == "X-FOO" && value.as_bytes() == Some(b"abcd".as_slice())
    )));
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn streaming_fetch_rejects_nul_and_literal8_context_before_or_during_payload() {
    for wire in [
        b"* 1 FETCH (BODY[] {1}\r\n\0)\r\n".as_slice(),
        b"* 1 FETCH (BODY[] ~{5}\r\n".as_slice(),
    ] {
        let (mut client, mut server) = client_pair();
        let server_wire = wire.to_vec();
        let server_task = tokio::spawn(async move {
            let _tag = expect_command(&mut server, "FETCH 1 BODY.PEEK[]").await;
            server
                .write_all(&server_wire)
                .await
                .expect("failed to write malformed FETCH response");
        });

        let sequence = SequenceSet::parse("1").expect("valid sequence set");
        let result = timeout(
            TEST_TIMEOUT,
            client.fetch_streaming(&sequence, "BODY.PEEK[]", |_chunk| Ok(())),
        )
        .await
        .expect("malformed streaming fetch timed out");
        assert!(result.is_err(), "malformed streaming literal must fail");
        let noop = client.noop().await;
        assert!(
            matches!(noop, Err(Error::Protocol(_))),
            "connection must be poisoned after malformed streamed input"
        );
        server_task.await.expect("server task panicked");
    }
}

#[tokio::test]
async fn uid_fetch_streaming_requires_implicit_uid_items() {
    for (response_fetch, should_succeed) in [
        ("* 1 FETCH (UID 8 BODY[] {4}\r\nbody)\r\n", true),
        ("* 1 FETCH (BODY[] {4}\r\nbody)\r\n", false),
    ] {
        let (mut client, mut server) = client_pair();
        let server_task = tokio::spawn(async move {
            let tag = expect_command(&mut server, "UID FETCH 1 BODY.PEEK[]").await;
            server
                .write_all(format!("{response_fetch}{tag} OK fetched\r\n").as_bytes())
                .await
                .expect("failed to write UID FETCH response");
            if should_succeed {
                let tag = expect_command(&mut server, "NOOP").await;
                server
                    .write_all(format!("{tag} OK noop complete\r\n").as_bytes())
                    .await
                    .expect("failed to write NOOP response");
            }
        });

        let sequence = SequenceSet::parse("1").expect("valid sequence set");
        let mut streamed = Vec::new();
        let result = timeout(
            TEST_TIMEOUT,
            client.uid_fetch_streaming(&sequence, "BODY.PEEK[]", |chunk| {
                streamed.extend_from_slice(chunk.bytes);
                Ok(())
            }),
        )
        .await
        .expect("streaming UID fetch timed out");
        if should_succeed {
            let fetched = result.expect("streaming UID fetch should succeed");
            assert_eq!(streamed, b"body");
            assert!(fetched[0].items.contains(&FetchItem::Uid(8)));
            timeout(TEST_TIMEOUT, client.noop())
                .await
                .expect("NOOP timed out")
                .expect("connection should remain usable");
        } else {
            assert!(
                matches!(result, Err(Error::UnexpectedResponse(_))),
                "missing implicit UID must be rejected after command completion"
            );
        }
        server_task.await.expect("server task panicked");
    }
}

#[tokio::test]
async fn streaming_fetch_tagged_no_is_command_failure_without_poisoning() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "FETCH 1 BODY.PEEK[]").await;
        server
            .write_all(
                format!("* 1 FETCH (BODY[] {{4}}\r\nhalf)\r\n{tag} NO fetch failed\r\n").as_bytes(),
            )
            .await
            .expect("failed to write failed FETCH response");
        let tag = expect_command(&mut server, "NOOP").await;
        server
            .write_all(format!("{tag} OK noop complete\r\n").as_bytes())
            .await
            .expect("failed to write NOOP response");
    });

    let sequence = SequenceSet::parse("1").expect("valid sequence set");
    let mut streamed = Vec::new();
    let result = timeout(
        TEST_TIMEOUT,
        client.fetch_streaming(&sequence, "BODY.PEEK[]", |chunk| {
            streamed.extend_from_slice(chunk.bytes);
            Ok(())
        }),
    )
    .await
    .expect("streaming fetch timed out");
    match result {
        Err(Error::CommandFailed { status, text, .. }) => {
            assert_eq!(status, "NO");
            assert_eq!(text, "fetch failed");
        }
        other => panic!("expected tagged NO command failure, got {other:?}"),
    }
    assert_eq!(streamed, b"half");
    timeout(TEST_TIMEOUT, client.noop())
        .await
        .expect("NOOP timed out")
        .expect("connection must remain usable after tagged NO");
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn streaming_fetch_timeout_poisons_the_connection() {
    let (client_side, mut server) = duplex(64 * 1024);
    let mut client = Client::from_stream_with_config(
        Box::new(client_side) as BoxedStream,
        ClientConfig {
            command_timeout: Some(Duration::from_millis(30)),
            ..ClientConfig::default()
        },
    );
    let server_task = tokio::spawn(async move {
        let _tag = expect_command(&mut server, "FETCH 1 BODY.PEEK[]").await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    });

    let sequence = SequenceSet::parse("1").expect("valid sequence set");
    let result = client
        .fetch_streaming(&sequence, "BODY.PEEK[]", |_chunk| Ok(()))
        .await;
    assert!(
        matches!(result, Err(Error::Timeout(_))),
        "streaming FETCH should time out"
    );
    let noop = client.noop().await;
    assert!(
        matches!(noop, Err(Error::Protocol(_))),
        "connection must be poisoned after a streaming FETCH timeout"
    );
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn idle_state_machine_receives_events_and_completes_with_done() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "IDLE").await;
        server
            .write_all(b"+ idling\r\n* 2 EXISTS\r\n")
            .await
            .expect("failed to write idle responses");

        let done = read_command(&mut server).await;
        assert_eq!(done, "DONE\r\n");
        server
            .write_all(format!("{tag} OK idle complete\r\n").as_bytes())
            .await
            .expect("failed to write idle completion");
    });

    timeout(TEST_TIMEOUT, client.idle_start())
        .await
        .expect("idle_start timed out")
        .expect("idle_start should succeed");
    let event = timeout(TEST_TIMEOUT, client.idle_next())
        .await
        .expect("idle_next timed out")
        .expect("idle_next should succeed");
    assert_eq!(event, UntaggedResponse::Exists(2));
    timeout(TEST_TIMEOUT, client.idle_stop())
        .await
        .expect("idle_stop timed out")
        .expect("idle_stop should succeed");
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn idle_start_queues_untagged_response_that_arrives_before_continuation() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "IDLE").await;
        server
            .write_all(b"* 3 EXISTS\r\n+ idling\r\n")
            .await
            .expect("failed to write idle responses");

        let done = read_command(&mut server).await;
        assert_eq!(done, "DONE\r\n");
        server
            .write_all(format!("{tag} OK idle complete\r\n").as_bytes())
            .await
            .expect("failed to write idle completion");
    });

    timeout(TEST_TIMEOUT, client.idle_start())
        .await
        .expect("idle_start timed out")
        .expect("idle_start should succeed");
    let event = timeout(TEST_TIMEOUT, client.idle_next())
        .await
        .expect("idle_next timed out")
        .expect("idle_next should succeed");
    assert_eq!(event, UntaggedResponse::Exists(3));
    timeout(TEST_TIMEOUT, client.idle_stop())
        .await
        .expect("idle_stop timed out")
        .expect("idle_stop should succeed");
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn commands_are_rejected_while_idle_is_active() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "IDLE").await;
        server
            .write_all(b"+ idling\r\n")
            .await
            .expect("failed to write continuation");
        let done = read_command(&mut server).await;
        assert_eq!(done, "DONE\r\n");
        server
            .write_all(format!("{tag} OK idle complete\r\n").as_bytes())
            .await
            .expect("failed to write idle completion");
    });

    timeout(TEST_TIMEOUT, client.idle_start())
        .await
        .expect("idle_start timed out")
        .expect("idle_start should succeed");
    let error = timeout(TEST_TIMEOUT, client.execute("NOOP"))
        .await
        .expect("execute timed out")
        .expect_err("execute must reject commands during IDLE");
    assert!(matches!(error, Error::Protocol(_)));
    timeout(TEST_TIMEOUT, client.idle_stop())
        .await
        .expect("idle_stop timed out")
        .expect("idle_stop should succeed");
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn enable_returns_enabled_capabilities_and_imap4rev2_convenience() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "ENABLE CONDSTORE QRESYNC").await;
        server
            .write_all(format!("* ENABLED CONDSTORE\r\n{tag} OK enable complete\r\n").as_bytes())
            .await
            .expect("failed to write ENABLE response");

        let tag = expect_command(&mut server, "ENABLE IMAP4rev2").await;
        server
            .write_all(format!("* ENABLED IMAP4rev2\r\n{tag} OK enable complete\r\n").as_bytes())
            .await
            .expect("failed to write IMAP4rev2 ENABLE response");
    });

    let enabled = timeout(TEST_TIMEOUT, client.enable(&["CONDSTORE", "QRESYNC"]))
        .await
        .expect("enable timed out")
        .expect("enable should succeed");
    assert_eq!(enabled, vec!["CONDSTORE"]);

    let imap4rev2 = timeout(TEST_TIMEOUT, client.enable_imap4rev2())
        .await
        .expect("enable_imap4rev2 timed out")
        .expect("enable_imap4rev2 should succeed");
    assert!(imap4rev2);
    assert_eq!(client.imap_revision(), ImapRevision::Rev2);
    assert!(client.supports_capability("IMAP4rev2"));
    assert!(
        client
            .capability_snapshot()
            .enabled()
            .iter()
            .any(|capability| capability == "IMAP4rev2")
    );
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn enable_without_enabled_response_is_unexpected() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "ENABLE CONDSTORE").await;
        server
            .write_all(format!("{tag} OK enable complete\r\n").as_bytes())
            .await
            .expect("failed to write ENABLE response");
    });

    let error = timeout(TEST_TIMEOUT, client.enable(&["CONDSTORE"]))
        .await
        .expect("enable timed out")
        .expect_err("ENABLE without ENABLED must be rejected");
    assert!(matches!(error, Error::UnexpectedResponse(_)));
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn mailbox_management_close_and_unselect_commands_are_serialized() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        for expected in [
            "CREATE \"Archive\"",
            "DELETE \"Old\"",
            "RENAME \"Archive\" \"Archive 2026\"",
            "SUBSCRIBE \"Archive 2026\"",
            "UNSUBSCRIBE \"Archive 2026\"",
            "CLOSE",
            "UNSELECT",
        ] {
            let tag = expect_command(&mut server, expected).await;
            server
                .write_all(format!("{tag} OK complete\r\n").as_bytes())
                .await
                .expect("failed to write command response");
        }
    });

    timeout(TEST_TIMEOUT, client.create("Archive"))
        .await
        .expect("create timed out")
        .expect("create should succeed");
    timeout(TEST_TIMEOUT, client.delete("Old"))
        .await
        .expect("delete timed out")
        .expect("delete should succeed");
    timeout(TEST_TIMEOUT, client.rename("Archive", "Archive 2026"))
        .await
        .expect("rename timed out")
        .expect("rename should succeed");
    timeout(TEST_TIMEOUT, client.subscribe("Archive 2026"))
        .await
        .expect("subscribe timed out")
        .expect("subscribe should succeed");
    timeout(TEST_TIMEOUT, client.unsubscribe("Archive 2026"))
        .await
        .expect("unsubscribe timed out")
        .expect("unsubscribe should succeed");
    timeout(TEST_TIMEOUT, client.close())
        .await
        .expect("close timed out")
        .expect("close should succeed");
    timeout(TEST_TIMEOUT, client.unselect())
        .await
        .expect("unselect timed out")
        .expect("unselect should succeed");
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn namespace_returns_the_parsed_namespace_value() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "NAMESPACE").await;
        server
            .write_all(
                format!(
                    "* NAMESPACE ((\"\" \"/\")) ((\"~\" \"/\")) NIL\r\n{tag} OK namespace complete\r\n"
                )
                .as_bytes(),
            )
            .await
            .expect("failed to write NAMESPACE response");
    });

    let namespace = timeout(TEST_TIMEOUT, client.namespace())
        .await
        .expect("namespace timed out")
        .expect("namespace should succeed");
    assert_eq!(namespace.personal.len(), 1);
    assert_eq!(namespace.personal[0].prefix, "");
    assert_eq!(namespace.personal[0].delimiter, Some('/'));
    assert_eq!(namespace.other_users.len(), 1);
    assert_eq!(namespace.other_users[0].prefix, "~");
    assert_eq!(namespace.other_users[0].delimiter, Some('/'));
    assert!(namespace.shared.is_empty());
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn expunge_and_uid_expunge_return_sequence_numbers() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "EXPUNGE").await;
        server
            .write_all(
                format!("* 3 EXPUNGE\r\n* 1 EXPUNGE\r\n{tag} OK expunge complete\r\n").as_bytes(),
            )
            .await
            .expect("failed to write EXPUNGE response");

        let tag = expect_command(&mut server, "UID EXPUNGE 3:4").await;
        server
            .write_all(format!("* 2 EXPUNGE\r\n{tag} OK uid expunge complete\r\n").as_bytes())
            .await
            .expect("failed to write UID EXPUNGE response");
    });

    let expunged = timeout(TEST_TIMEOUT, client.expunge())
        .await
        .expect("expunge timed out")
        .expect("expunge should succeed");
    assert_eq!(expunged, vec![3, 1]);

    let sequence = SequenceSet::parse("3:4").expect("valid sequence set");
    let uid_expunged = timeout(TEST_TIMEOUT, client.uid_expunge(&sequence))
        .await
        .expect("uid_expunge timed out")
        .expect("uid_expunge should succeed");
    assert_eq!(uid_expunged, vec![2]);
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn store_and_uid_store_return_fetch_responses() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "STORE 1:2 +FLAGS (\\Seen)").await;
        server
            .write_all(
                format!("* 1 FETCH (FLAGS (\\Seen))\r\n{tag} OK store complete\r\n").as_bytes(),
            )
            .await
            .expect("failed to write STORE response");

        let tag = expect_command(&mut server, "UID STORE 1:2 +FLAGS.SILENT (\\Seen)").await;
        server
            .write_all(format!("{tag} OK uid store complete\r\n").as_bytes())
            .await
            .expect("failed to write UID STORE response");
    });

    let sequence = SequenceSet::parse("1:2").expect("valid sequence set");
    let fetched = timeout(TEST_TIMEOUT, client.store(&sequence, "+FLAGS", &["\\Seen"]))
        .await
        .expect("store timed out")
        .expect("store should succeed");
    assert_eq!(fetched.len(), 1);
    assert!(
        fetched[0]
            .items
            .contains(&FetchItem::Flags(vec![Flag::Seen]))
    );

    let silent = timeout(
        TEST_TIMEOUT,
        client.uid_store(&sequence, "+FLAGS.SILENT", &["\\Seen"]),
    )
    .await
    .expect("uid_store timed out")
    .expect("uid_store should succeed");
    assert!(silent.is_empty());
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn uid_copy_and_uid_move_are_serialized_in_order() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "UID COPY 1:4 \"Archive\"").await;
        server
            .write_all(format!("{tag} OK copied\r\n").as_bytes())
            .await
            .expect("failed to write UID COPY response");

        let tag = expect_command(&mut server, "UID MOVE 1:4 \"Archive\"").await;
        server
            .write_all(format!("{tag} OK moved\r\n").as_bytes())
            .await
            .expect("failed to write UID MOVE response");
    });

    let sequence = SequenceSet::parse("1:4").expect("valid sequence set");
    timeout(TEST_TIMEOUT, client.uid_copy(&sequence, "Archive"))
        .await
        .expect("uid_copy timed out")
        .expect("uid_copy should succeed");
    timeout(TEST_TIMEOUT, client.uid_move(&sequence, "Archive"))
        .await
        .expect("uid_move timed out")
        .expect("uid_move should succeed");
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn append_waits_for_continuation_and_sends_exact_binary_payload() {
    let payload: &[u8] = b"From: a@example.test\r\n\r\nbinary:\x00\xff\r\nend";
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let expected = format!(
            "APPEND \"INBOX\" ($Important) \"17-Nov-2026 12:34:56 +0000\" {{{}}}",
            payload.len()
        );
        let tag = expect_command(&mut server, &expected).await;
        server
            .write_all(b"* 8 EXISTS\r\n+ send the message\r\n")
            .await
            .expect("failed to write APPEND continuation");

        let mut received = vec![0_u8; payload.len() + 2];
        timeout(TEST_TIMEOUT, server.read_exact(&mut received))
            .await
            .expect("timed out waiting for APPEND payload")
            .expect("failed to read APPEND payload");
        assert_eq!(&received[..payload.len()], payload);
        assert_eq!(&received[payload.len()..], b"\r\n");

        server
            .write_all(format!("{tag} OK [APPENDUID 77 42] appended\r\n").as_bytes())
            .await
            .expect("failed to write APPEND completion");
    });

    timeout(
        TEST_TIMEOUT,
        client.append(
            "INBOX",
            &["$Important"],
            Some("17-Nov-2026 12:34:56 +0000"),
            payload,
        ),
    )
    .await
    .expect("append timed out")
    .expect("append should succeed");
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn append_does_not_send_payload_when_command_fails_before_continuation() {
    let payload: &[u8] = b"message bytes";
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let expected = format!("APPEND \"INBOX\" {{{}}}", payload.len());
        let tag = expect_command(&mut server, &expected).await;
        server
            .write_all(format!("{tag} NO mailbox is read-only\r\n").as_bytes())
            .await
            .expect("failed to write APPEND rejection");

        let mut byte = [0_u8; 1];
        timeout(Duration::from_millis(50), server.read_exact(&mut byte))
            .await
            .is_err()
    });

    let error = timeout(TEST_TIMEOUT, client.append("INBOX", &[], None, payload))
        .await
        .expect("append timed out")
        .expect_err("append should fail");
    match error {
        Error::CommandFailed { status, text, .. } => {
            assert_eq!(status, "NO");
            assert_eq!(text, "mailbox is read-only");
        }
        other => panic!("expected command failure, got {other:?}"),
    }
    assert!(
        server_task.await.expect("server task panicked"),
        "client must not send payload bytes after a pre-continuation failure"
    );
}

#[tokio::test]
async fn append_returns_tagged_failure_after_payload_completion() {
    let payload: &[u8] = b"payload\x00\xff";
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let expected = format!("APPEND \"INBOX\" {{{}}}", payload.len());
        let tag = expect_command(&mut server, &expected).await;
        server
            .write_all(b"+ go ahead\r\n")
            .await
            .expect("failed to write continuation");

        let mut received = vec![0_u8; payload.len() + 2];
        server
            .read_exact(&mut received)
            .await
            .expect("failed to read payload");
        assert_eq!(&received[..payload.len()], payload);
        server
            .write_all(format!("{tag} NO append rejected after data\r\n").as_bytes())
            .await
            .expect("failed to write APPEND completion");
    });

    let error = timeout(TEST_TIMEOUT, client.append("INBOX", &[], None, payload))
        .await
        .expect("append timed out")
        .expect_err("append should fail");
    match error {
        Error::CommandFailed { status, text, .. } => {
            assert_eq!(status, "NO");
            assert_eq!(text, "append rejected after data");
        }
        other => panic!("expected command failure, got {other:?}"),
    }
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn streaming_append_reads_exact_length_in_chunks_and_returns_metadata() {
    let payload: Vec<u8> = (0..20_000).map(|index| (index % 251) as u8).collect();
    let mut input = payload.clone();
    input.extend_from_slice(b"extra bytes that must remain unread");
    let declared_len = payload.len();
    let mut reader = ChunkedReader::new(&input, 7);

    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let expected = format!("APPEND \"Archive\" {{{declared_len}}}");
        let tag = expect_command(&mut server, &expected).await;
        server
            .write_all(b"+ send the message\r\n")
            .await
            .expect("failed to write APPEND continuation");

        let mut received = vec![0_u8; declared_len + 2];
        timeout(TEST_TIMEOUT, server.read_exact(&mut received))
            .await
            .expect("timed out waiting for streaming APPEND payload")
            .expect("failed to read streaming APPEND payload");
        assert_eq!(&received[..declared_len], payload);
        assert_eq!(&received[declared_len..], b"\r\n");

        server
            .write_all(format!("{tag} OK [APPENDUID 99 1234] appended\r\n").as_bytes())
            .await
            .expect("failed to write APPEND completion");
    });

    let operation = timeout(
        TEST_TIMEOUT,
        client.append_streaming_detailed("Archive", &[], None, declared_len, &mut reader),
    )
    .await
    .expect("streaming append timed out")
    .expect("streaming append should succeed");
    assert_eq!(
        operation.metadata.append_uid(),
        Some(AppendUid {
            uid_validity: 99,
            uid: 1234,
        })
    );
    assert_eq!(
        reader.position, declared_len,
        "bytes beyond the declared literal length must remain unread"
    );
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn streaming_append_zero_length_sends_only_the_literal_terminator() {
    let input: &[u8] = b"";
    let mut reader = ChunkedReader::new(input, 1);
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "APPEND \"INBOX\" {0}").await;
        server
            .write_all(b"+ send the message\r\n")
            .await
            .expect("failed to write APPEND continuation");

        let mut received = [0_u8; 2];
        timeout(TEST_TIMEOUT, server.read_exact(&mut received))
            .await
            .expect("timed out waiting for zero-length APPEND terminator")
            .expect("failed to read zero-length APPEND terminator");
        assert_eq!(&received, b"\r\n");
        server
            .write_all(format!("{tag} OK appended\r\n").as_bytes())
            .await
            .expect("failed to write APPEND completion");
    });

    timeout(
        TEST_TIMEOUT,
        client.append_streaming("INBOX", &[], None, 0, &mut reader),
    )
    .await
    .expect("zero-length streaming append timed out")
    .expect("zero-length streaming append should succeed");
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn streaming_append_does_not_read_payload_before_continuation() {
    let input: &[u8] = b"message bytes";
    let mut reader = ChunkedReader::new(input, 2);
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let expected = format!("APPEND \"INBOX\" {{{}}}", input.len());
        let tag = expect_command(&mut server, &expected).await;
        server
            .write_all(format!("{tag} NO mailbox is read-only\r\n").as_bytes())
            .await
            .expect("failed to write APPEND rejection");
    });

    let error = timeout(
        TEST_TIMEOUT,
        client.append_streaming("INBOX", &[], None, input.len(), &mut reader),
    )
    .await
    .expect("streaming append timed out")
    .expect_err("streaming append should fail");
    assert!(matches!(error, Error::CommandFailed { .. }));
    assert_eq!(
        reader.position, 0,
        "payload bytes must not be consumed before server permission"
    );
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn streaming_append_early_eof_poisons_the_connection() {
    let input: &[u8] = b"abc";
    let mut reader = ChunkedReader::new(input, 2);
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let _tag = expect_command(&mut server, "APPEND \"INBOX\" {8}").await;
        server
            .write_all(b"+ send the message\r\n")
            .await
            .expect("failed to write APPEND continuation");

        let mut received = vec![0_u8; 10];
        let result = timeout(TEST_TIMEOUT, server.read_exact(&mut received)).await;
        match result {
            Ok(Err(_)) | Err(_) => {}
            Ok(Ok(_)) => panic!("a short APPEND reader must not produce a complete literal"),
        }
    });

    let error = timeout(
        TEST_TIMEOUT,
        client.append_streaming("INBOX", &[], None, 8, &mut reader),
    )
    .await
    .expect("streaming append timed out")
    .expect_err("a short streaming APPEND reader must fail");
    match error {
        Error::InvalidInput(message) => assert!(message.contains("advertised literal length")),
        other => panic!("expected invalid input error, got {other:?}"),
    }

    let error = timeout(TEST_TIMEOUT, client.execute("NOOP"))
        .await
        .expect("post-poison NOOP timed out")
        .expect_err("later commands must fail locally after APPEND desynchronization");
    assert!(matches!(error, Error::Protocol(_)));
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn multiappend_waits_for_each_continuation_and_preserves_wire_order() {
    let first: &[u8] = b"first";
    let second: &[u8] = b"second";
    let first_date = "17-Nov-2026 12:34:56 +0000";
    let second_date = "18-Nov-2026 01:02:03 -0530";
    let (mut client, mut server) = client_pair_with_capabilities("IMAP4rev1 MULTIAPPEND").await;

    let server_task = tokio::spawn(async move {
        let expected = format!(
            "APPEND \"INBOX\" (\\Seen) \"{first_date}\" {{{}}}",
            first.len()
        );
        let tag = expect_command(&mut server, &expected).await;
        assert!(
            no_client_bytes_arrive(&mut server, Duration::from_millis(30)).await,
            "client sent the first literal before its continuation"
        );

        server
            .write_all(b"* 8 EXISTS\r\n+ send the first message\r\n")
            .await
            .expect("failed to write first continuation");
        let second_prefix = format!(
            " (\\Answered $Important) \"{second_date}\" {{{}}}\r\n",
            second.len()
        );
        let wire = read_wire_bytes(&mut server, first.len() + second_prefix.len()).await;
        assert_eq!(&wire[..first.len()], first);
        assert_eq!(&wire[first.len()..], second_prefix.as_bytes());
        assert!(
            no_client_bytes_arrive(&mut server, Duration::from_millis(30)).await,
            "client sent the second literal before its continuation"
        );

        server
            .write_all(b"+ send the second message\r\n")
            .await
            .expect("failed to write second continuation");
        let wire = read_wire_bytes(&mut server, second.len() + 2).await;
        assert_eq!(&wire[..second.len()], second);
        assert_eq!(&wire[second.len()..], b"\r\n");
        server
            .write_all(format!("{tag} OK [APPENDUID 77 42:43] appended\r\n").as_bytes())
            .await
            .expect("failed to write MULTIAPPEND completion");
    });

    let operation = timeout(
        TEST_TIMEOUT,
        client.append_multi_detailed(
            "INBOX",
            vec![
                AppendMessage::bytes(&["\\Seen"], Some(first_date), first),
                AppendMessage::bytes(&["\\Answered", "$Important"], Some(second_date), second),
            ],
        ),
    )
    .await
    .expect("MULTIAPPEND timed out")
    .expect("MULTIAPPEND should succeed");

    assert_eq!(
        operation.metadata.append_uid_set(),
        Some(AppendUidSet {
            uid_validity: 77,
            uid_set: "42:43".to_owned(),
        })
    );
    assert!(
        operation
            .metadata
            .responses
            .iter()
            .any(|response| matches!(response, UntaggedResponse::Exists(8))),
        "untagged responses before continuations must be retained"
    );
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn multiappend_streams_large_messages_and_frames_empty_literals() {
    let payload: Vec<u8> = (0..100_000)
        .map(|index| ((index % 250) + 1) as u8)
        .collect();
    let mut input = payload.clone();
    input.extend_from_slice(b"unread trailing bytes");
    let declared_len = payload.len();
    let mut reader = ChunkedReader::new(&input, 997);
    let trailing: &[u8] = b"end";
    let (mut client, mut server) = client_pair_with_capabilities("IMAP4rev1 MULTIAPPEND").await;

    let server_task = tokio::spawn(async move {
        let expected = format!("APPEND \"Archive\" {{{declared_len}}}");
        let tag = expect_command(&mut server, &expected).await;
        server
            .write_all(b"+ send the large message\r\n")
            .await
            .expect("failed to write large literal continuation");

        let empty_prefix = " {0}\r\n";
        let wire = read_wire_bytes(&mut server, declared_len + empty_prefix.len()).await;
        assert_eq!(&wire[..declared_len], payload);
        assert_eq!(&wire[declared_len..], empty_prefix.as_bytes());

        server
            .write_all(b"+ accept the empty literal\r\n")
            .await
            .expect("failed to write empty literal continuation");
        let final_prefix = " (\\Draft) {3}\r\n";
        let wire = read_wire_bytes(&mut server, final_prefix.len()).await;
        assert_eq!(wire, final_prefix.as_bytes());

        server
            .write_all(b"+ send the final message\r\n")
            .await
            .expect("failed to write final continuation");
        let wire = read_wire_bytes(&mut server, trailing.len() + 2).await;
        assert_eq!(&wire[..trailing.len()], trailing);
        assert_eq!(&wire[trailing.len()..], b"\r\n");
        server
            .write_all(format!("{tag} OK [APPENDUID 91 100,102:103] appended\r\n").as_bytes())
            .await
            .expect("failed to write MULTIAPPEND completion");
    });

    let operation = timeout(
        TEST_TIMEOUT,
        client.append_multi_detailed(
            "Archive",
            vec![
                AppendMessage::reader(&[], None, declared_len, &mut reader),
                AppendMessage::bytes(&[], None, b""),
                AppendMessage::bytes(&["\\Draft"], None, trailing),
            ],
        ),
    )
    .await
    .expect("streaming MULTIAPPEND timed out")
    .expect("streaming MULTIAPPEND should succeed");

    assert_eq!(
        operation.metadata.append_uid_set(),
        Some(AppendUidSet {
            uid_validity: 91,
            uid_set: "100,102:103".to_owned(),
        })
    );
    assert_eq!(reader.position, declared_len);
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn multiappend_non_sync_memory_literals_do_not_wait_for_continuations() {
    let first: &[u8] = b"first";
    let second: &[u8] = b"second";
    let (mut client, mut server) =
        client_pair_with_capabilities("IMAP4rev1 MULTIAPPEND LITERAL+").await;

    let server_task = tokio::spawn(async move {
        let expected = format!("APPEND \"INBOX\" {{{}+}}", first.len());
        let tag = expect_command(&mut server, &expected).await;

        let second_prefix = format!(" {{{}+}}\r\n", second.len());
        let wire = read_wire_bytes(&mut server, first.len() + second_prefix.len()).await;
        assert_eq!(&wire[..first.len()], first);
        assert_eq!(&wire[first.len()..], second_prefix.as_bytes());

        let wire = read_wire_bytes(&mut server, second.len() + 2).await;
        assert_eq!(&wire[..second.len()], second);
        assert_eq!(&wire[second.len()..], b"\r\n");
        server
            .write_all(format!("{tag} OK appended\r\n").as_bytes())
            .await
            .expect("failed to write MULTIAPPEND completion");
    });

    timeout(
        TEST_TIMEOUT,
        client.append_multi(
            "INBOX",
            vec![
                AppendMessage::bytes(&[], None, first).with_non_synchronizing_literal(),
                AppendMessage::bytes(&[], None, second).with_non_synchronizing_literal(),
            ],
        ),
    )
    .await
    .expect("non-synchronizing MULTIAPPEND timed out")
    .expect("non-synchronizing MULTIAPPEND should succeed");
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn multiappend_non_sync_literal8_frames_nul_without_continuations() {
    let first: &[u8] = b"a\0";
    let second: &[u8] = b"b\0c";
    let (mut client, mut server) =
        client_pair_with_capabilities("IMAP4rev1 MULTIAPPEND BINARY LITERAL+").await;

    let server_task = tokio::spawn(async move {
        let expected = format!("APPEND \"INBOX\" ~{{{}+}}", first.len());
        let tag = expect_command(&mut server, &expected).await;
        let second_prefix = format!(" ~{{{}+}}\r\n", second.len());
        let wire = read_wire_bytes(&mut server, first.len() + second_prefix.len()).await;
        assert_eq!(&wire[..first.len()], first);
        assert_eq!(&wire[first.len()..], second_prefix.as_bytes());
        let wire = read_wire_bytes(&mut server, second.len() + 2).await;
        assert_eq!(&wire[..second.len()], second);
        assert_eq!(&wire[second.len()..], b"\r\n");
        server
            .write_all(format!("{tag} OK appended\r\n").as_bytes())
            .await
            .expect("failed to write MULTIAPPEND completion");
    });

    timeout(
        TEST_TIMEOUT,
        client.append_multi(
            "INBOX",
            vec![
                AppendMessage::bytes(&[], None, first)
                    .with_literal8()
                    .with_non_synchronizing_literal(),
                AppendMessage::bytes(&[], None, second)
                    .with_literal8()
                    .with_non_synchronizing_literal(),
            ],
        ),
    )
    .await
    .expect("literal8 MULTIAPPEND timed out")
    .expect("literal8 MULTIAPPEND should succeed");
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn multiappend_literal8_frames_nul_and_coexists_with_ordinary_literals() {
    let ordinary: &[u8] = b"a\xffb";
    let binary: &[u8] = b"x\0y\0";
    let (mut client, mut server) =
        client_pair_with_capabilities("IMAP4rev1 MULTIAPPEND BINARY").await;

    let server_task = tokio::spawn(async move {
        let expected = format!("APPEND \"INBOX\" {{{}}}", ordinary.len());
        let tag = expect_command(&mut server, &expected).await;
        server
            .write_all(b"+ ordinary\r\n")
            .await
            .expect("failed to write ordinary continuation");
        let second_prefix = format!(" ~{{{}}}\r\n", binary.len());
        let wire = read_wire_bytes(&mut server, ordinary.len() + second_prefix.len()).await;
        assert_eq!(&wire[..ordinary.len()], ordinary);
        assert_eq!(&wire[ordinary.len()..], second_prefix.as_bytes());
        server
            .write_all(b"+ binary\r\n")
            .await
            .expect("failed to write literal8 continuation");
        let wire = read_wire_bytes(&mut server, binary.len() + 2).await;
        assert_eq!(&wire[..binary.len()], binary);
        assert_eq!(&wire[binary.len()..], b"\r\n");
        server
            .write_all(format!("{tag} OK appended\r\n").as_bytes())
            .await
            .expect("failed to write completion");
    });

    timeout(
        TEST_TIMEOUT,
        client.append_multi(
            "INBOX",
            vec![
                AppendMessage::bytes(&[], None, ordinary),
                AppendMessage::bytes(&[], None, binary).with_literal8(),
            ],
        ),
    )
    .await
    .expect("mixed-literal MULTIAPPEND timed out")
    .expect("mixed-literal MULTIAPPEND should succeed");
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn multiappend_rejects_nul_in_memory_ordinary_literal_before_write() {
    let (mut client, mut server) = client_pair_with_capabilities("IMAP4rev1 MULTIAPPEND").await;
    let error = timeout(
        TEST_TIMEOUT,
        client.append_multi(
            "INBOX",
            vec![
                AppendMessage::bytes(&[], None, b"ok"),
                AppendMessage::bytes(&[], None, b"bad\0payload"),
            ],
        ),
    )
    .await
    .expect("local MULTIAPPEND validation timed out")
    .expect_err("ordinary literals containing NUL must be rejected");
    match error {
        Error::InvalidInput(message) => assert!(message.contains("NUL")),
        other => panic!("expected invalid input error, got {other:?}"),
    }
    assert!(no_client_bytes_arrive(&mut server, Duration::from_millis(30)).await);
}

#[tokio::test]
async fn multiappend_validates_capabilities_and_controlled_literal_forms() {
    {
        let (mut client, _server) = client_pair_with_capabilities("IMAP4rev1 MULTIAPPEND").await;
        let error = client
            .append_multi("INBOX", vec![])
            .await
            .expect_err("an empty message list must be rejected");
        assert!(matches!(error, Error::InvalidInput(_)));
    }

    {
        let (mut client, _server) = client_pair_with_capabilities("IMAP4rev1").await;
        let error = client
            .append_multi(
                "INBOX",
                vec![
                    AppendMessage::bytes(&[], None, b"one"),
                    AppendMessage::bytes(&[], None, b"two"),
                ],
            )
            .await
            .expect_err("multiple messages must require MULTIAPPEND");
        assert!(matches!(error, Error::InvalidInput(_)));
    }

    {
        let (mut client, _server) = client_pair_with_capabilities("IMAP4rev1 MULTIAPPEND").await;
        let error = client
            .append_multi(
                "INBOX",
                vec![AppendMessage::bytes(&[], None, b"a\0").with_literal8()],
            )
            .await
            .expect_err("literal8 must require BINARY");
        assert!(matches!(error, Error::InvalidInput(_)));
    }

    {
        let (mut client, _server) = client_pair_with_capabilities("IMAP4rev1 MULTIAPPEND").await;
        let error = client
            .append_multi(
                "INBOX",
                vec![AppendMessage::bytes(&[], None, b"small").with_non_synchronizing_literal()],
            )
            .await
            .expect_err("non-synchronizing literals must require a literal capability");
        assert!(matches!(error, Error::InvalidInput(_)));
    }

    {
        let (mut client, _server) =
            client_pair_with_capabilities("IMAP4rev2 MULTIAPPEND BINARY").await;
        let error = client
            .append_multi(
                "INBOX",
                vec![
                    AppendMessage::bytes(&[], None, b"a\0")
                        .with_literal8()
                        .with_non_synchronizing_literal(),
                ],
            )
            .await
            .expect_err(
                "literal8 non-synchronizing literals must require explicit LITERAL support",
            );
        assert!(matches!(error, Error::InvalidInput(_)));
    }

    {
        let oversized = vec![0_u8; 4097];
        let (mut client, _server) = client_pair_with_capabilities("IMAP4rev2 MULTIAPPEND").await;
        let error = client
            .append_multi(
                "INBOX",
                vec![AppendMessage::bytes(&[], None, &oversized).with_non_synchronizing_literal()],
            )
            .await
            .expect_err("IMAP4rev2 non-synchronizing literals over 4096 bytes must be rejected");
        assert!(matches!(error, Error::InvalidInput(_)));
    }

    {
        let input: &[u8] = b"abc";
        let mut reader = ChunkedReader::new(input, 1);
        let (mut client, _server) =
            client_pair_with_capabilities("IMAP4rev1 MULTIAPPEND LITERAL+").await;
        let error = client
            .append_multi(
                "INBOX",
                vec![
                    AppendMessage::reader(&[], None, input.len(), &mut reader)
                        .with_non_synchronizing_literal(),
                ],
            )
            .await
            .expect_err("streaming non-synchronizing literals must be rejected");
        match error {
            Error::InvalidInput(message) => assert!(message.contains("synchronizing")),
            other => panic!("expected invalid input error, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn multiappend_tagged_no_before_first_continuation_is_typed_and_synchronized() {
    let (mut client, mut server) = client_pair_with_capabilities("IMAP4rev1 MULTIAPPEND").await;
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "APPEND \"INBOX\" {4}").await;
        server
            .write_all(format!("{tag} NO [TRYCREATE] missing mailbox\r\n").as_bytes())
            .await
            .expect("failed to write early NO");
        let tag = expect_command(&mut server, "NOOP").await;
        server
            .write_all(format!("{tag} OK still synchronized\r\n").as_bytes())
            .await
            .expect("failed to write NOOP response");
    });

    let error = timeout(
        TEST_TIMEOUT,
        client.append_multi(
            "INBOX",
            vec![
                AppendMessage::bytes(&[], None, b"one!"),
                AppendMessage::bytes(&[], None, b"two!"),
            ],
        ),
    )
    .await
    .expect("MULTIAPPEND timed out")
    .expect_err("early tagged NO must fail the command");
    match error {
        Error::CommandFailed {
            status,
            text,
            response_code,
        } => {
            assert_eq!(status, "NO");
            assert_eq!(text, "missing mailbox");
            assert_eq!(response_code, Some(ResponseCode::TryCreate));
        }
        other => panic!("expected command failure, got {other:?}"),
    }
    timeout(TEST_TIMEOUT, client.noop())
        .await
        .expect("NOOP timed out")
        .expect("connection must remain synchronized after early tagged NO");
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn multiappend_tagged_bad_after_complete_literal_stops_before_next_reader() {
    let first: &[u8] = b"first";
    let second_input: &[u8] = b"second";
    let mut second_reader = ChunkedReader::new(second_input, 2);
    let (mut client, mut server) = client_pair_with_capabilities("IMAP4rev1 MULTIAPPEND").await;

    let server_task = tokio::spawn(async move {
        let expected = format!("APPEND \"INBOX\" {{{}}}", first.len());
        let tag = expect_command(&mut server, &expected).await;
        server
            .write_all(b"+ first\r\n")
            .await
            .expect("failed to write first continuation");
        let second_prefix = format!(" {{{}}}\r\n", second_input.len());
        let wire = read_wire_bytes(&mut server, first.len() + second_prefix.len()).await;
        assert_eq!(&wire[..first.len()], first);
        assert_eq!(&wire[first.len()..], second_prefix.as_bytes());
        server
            .write_all(format!("{tag} BAD append cancelled\r\n").as_bytes())
            .await
            .expect("failed to write tagged NO");
        let tag = expect_command(&mut server, "NOOP").await;
        server
            .write_all(format!("{tag} OK still synchronized\r\n").as_bytes())
            .await
            .expect("failed to write NOOP response");
    });

    let error = timeout(
        TEST_TIMEOUT,
        client.append_multi(
            "INBOX",
            vec![
                AppendMessage::bytes(&[], None, first),
                AppendMessage::reader(&[], None, second_input.len(), &mut second_reader),
            ],
        ),
    )
    .await
    .expect("MULTIAPPEND timed out")
    .expect_err("tagged BAD after a complete literal must fail the command");
    match error {
        Error::CommandFailed { status, .. } => assert_eq!(status, "BAD"),
        other => panic!("expected command failure, got {other:?}"),
    }
    assert_eq!(second_reader.position, 0);
    timeout(TEST_TIMEOUT, client.noop())
        .await
        .expect("NOOP timed out")
        .expect("connection must remain synchronized after a boundary-aligned tagged BAD");
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn multiappend_streaming_early_eof_poisons_the_connection() {
    let first: &[u8] = b"ok";
    let short_input: &[u8] = b"abc";
    let mut reader = ChunkedReader::new(short_input, 2);
    let (mut client, mut server) = client_pair_with_capabilities("IMAP4rev1 MULTIAPPEND").await;

    let server_task = tokio::spawn(async move {
        let expected = format!("APPEND \"INBOX\" {{{}}}", first.len());
        let _tag = expect_command(&mut server, &expected).await;
        server
            .write_all(b"+ first\r\n")
            .await
            .expect("failed to write first continuation");
        let second_prefix = " {8}\r\n";
        let wire = read_wire_bytes(&mut server, first.len() + second_prefix.len()).await;
        assert_eq!(&wire[..first.len()], first);
        assert_eq!(&wire[first.len()..], second_prefix.as_bytes());
        server
            .write_all(b"+ second\r\n")
            .await
            .expect("failed to write second continuation");
        let mut received = vec![0_u8; 10];
        let result = timeout(TEST_TIMEOUT, server.read_exact(&mut received)).await;
        match result {
            Ok(Err(_)) | Err(_) => {}
            Ok(Ok(_)) => panic!("a short reader must not produce a complete literal"),
        }
    });

    let error = timeout(
        TEST_TIMEOUT,
        client.append_multi(
            "INBOX",
            vec![
                AppendMessage::bytes(&[], None, first),
                AppendMessage::reader(&[], None, 8, &mut reader),
            ],
        ),
    )
    .await
    .expect("MULTIAPPEND timed out")
    .expect_err("a short streaming reader must fail");
    match error {
        Error::InvalidInput(message) => assert!(message.contains("advertised literal length")),
        other => panic!("expected invalid input error, got {other:?}"),
    }

    let error = timeout(TEST_TIMEOUT, client.execute("NOOP"))
        .await
        .expect("post-poison NOOP timed out")
        .expect_err("later commands must fail locally after MULTIAPPEND desynchronization");
    assert!(matches!(error, Error::Protocol(_)));
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn configured_logical_response_limit_is_enforced() {
    let (mut client, mut server) = client_pair();
    let limits = ProtocolLimits::default()
        .with_max_logical_response_bytes(24)
        .expect("non-zero response limit should be valid");
    client.set_protocol_limits(limits);
    assert_eq!(client.protocol_limits(), limits);

    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "NOOP").await;
        server
            .write_all(
                format!("{tag} OK this tagged response is beyond the configured limit\r\n")
                    .as_bytes(),
            )
            .await
            .expect("failed to write oversized response");
    });

    let error = timeout(TEST_TIMEOUT, client.noop())
        .await
        .expect("NOOP timed out")
        .expect_err("oversized response must fail");
    match error {
        Error::Protocol(message) => assert!(message.contains("maximum logical response size")),
        other => panic!("expected protocol error, got {other:?}"),
    }

    let error = timeout(TEST_TIMEOUT, client.execute("NOOP"))
        .await
        .expect("post-poison NOOP timed out")
        .expect_err("oversized response assembly must poison the connection");
    assert!(matches!(error, Error::Protocol(_)));
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn configured_esearch_expansion_limit_is_enforced_without_poisoning() {
    let (mut client, mut server) = client_pair();
    client.set_protocol_limits(ProtocolLimits::default().with_max_expanded_sequence_results(2));

    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "SEARCH ALL").await;
        server
            .write_all(
                format!("* ESEARCH ALL 1:3 COUNT 3\r\n{tag} OK search complete\r\n").as_bytes(),
            )
            .await
            .expect("failed to write oversized ESEARCH response");

        let tag = expect_command(&mut server, "NOOP").await;
        server
            .write_all(format!("{tag} OK still synchronized\r\n").as_bytes())
            .await
            .expect("failed to write NOOP response");
    });

    let error = timeout(TEST_TIMEOUT, client.search("ALL"))
        .await
        .expect("SEARCH timed out")
        .expect_err("oversized ESEARCH expansion must fail");
    match error {
        Error::UnexpectedResponse(message) => assert!(message.contains("entry limit")),
        other => panic!("expected unexpected-response error, got {other:?}"),
    }

    timeout(TEST_TIMEOUT, client.noop())
        .await
        .expect("NOOP timed out")
        .expect("conversion failure must not poison the connection");
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn compact_esearch_response_is_preserved_and_reusable_as_a_command_set() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "UID SEARCH ALL").await;
        server
            .write_all(
                format!(
                    "* ESEARCH (TAG \"{tag}\") UID MIN 102 ALL 102:103,105 COUNT 3\r\n{tag} OK search\r\n"
                )
                .as_bytes(),
            )
            .await
            .expect("failed to write compact ESEARCH response");

        let tag = expect_command(&mut server, "UID FETCH 102:103,105 (FLAGS)").await;
        server
            .write_all(
                format!("* 1 FETCH (UID 102 FLAGS (\\Seen))\r\n{tag} OK fetch\r\n").as_bytes(),
            )
            .await
            .expect("failed to write FETCH response");
    });

    let response = timeout(TEST_TIMEOUT, client.uid_search_response("ALL"))
        .await
        .expect("uid_search_response timed out")
        .expect("compact UID SEARCH should succeed")
        .expect("ESEARCH response should be present");
    let SearchResponse::ESearch(esearch) = response else {
        panic!("expected ESEARCH response, got {response:?}");
    };
    assert!(esearch.uid);
    assert_eq!(esearch.min, Some(102));
    assert_eq!(esearch.count, Some(3));
    let all = esearch.all.expect("ALL should be present");
    assert_eq!(all.as_str(), "102:103,105");

    let fetched = timeout(TEST_TIMEOUT, client.uid_fetch(&all, "(FLAGS)"))
        .await
        .expect("uid_fetch timed out")
        .expect("compact search result should be reusable as a UID set");
    assert_eq!(fetched.len(), 1);
    assert!(fetched[0].items.contains(&FetchItem::Uid(102)));
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn wildcard_esearch_fails_only_the_vector_compatibility_conversion() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "SEARCH ALL").await;
        server
            .write_all(format!("* ESEARCH ALL 1:* COUNT 2\r\n{tag} OK search\r\n").as_bytes())
            .await
            .expect("failed to write wildcard ESEARCH response");

        let tag = expect_command(&mut server, "SEARCH ALL").await;
        server
            .write_all(format!("* ESEARCH ALL 1:* COUNT 2\r\n{tag} OK search\r\n").as_bytes())
            .await
            .expect("failed to write second wildcard ESEARCH response");
    });

    let error = timeout(TEST_TIMEOUT, client.search("ALL"))
        .await
        .expect("SEARCH timed out")
        .expect_err("vector SEARCH must reject wildcard ESEARCH ALL");
    match error {
        Error::UnexpectedResponse(message) => assert!(message.contains("compact-preserving")),
        other => panic!("expected unexpected-response error, got {other:?}"),
    }

    let response = timeout(TEST_TIMEOUT, client.search_response("ALL"))
        .await
        .expect("search_response timed out")
        .expect("compact SEARCH should succeed")
        .expect("ESEARCH response should be present");
    let SearchResponse::ESearch(esearch) = response else {
        panic!("expected ESEARCH response, got {response:?}");
    };
    let all = esearch.all.expect("ALL should be present");
    assert_eq!(all.as_str(), "1:*");
    assert!(all.contains_star());
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn bare_and_count_only_esearch_results_are_exposed_without_all() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "UID SEARCH ALL").await;
        server
            .write_all(format!("* ESEARCH UID\r\n{tag} OK search\r\n").as_bytes())
            .await
            .expect("failed to write bare ESEARCH response");

        let tag = expect_command(&mut server, "UID SEARCH ALL").await;
        server
            .write_all(format!("* ESEARCH UID\r\n{tag} OK search\r\n").as_bytes())
            .await
            .expect("failed to write second bare ESEARCH response");

        let tag = expect_command(&mut server, "UID SEARCH RETURN (COUNT) ALL").await;
        server
            .write_all(format!("* ESEARCH UID COUNT 7\r\n{tag} OK search\r\n").as_bytes())
            .await
            .expect("failed to write COUNT-only ESEARCH response");
    });

    let response = timeout(TEST_TIMEOUT, client.uid_search_response("ALL"))
        .await
        .expect("uid_search_response timed out")
        .expect("bare UID ESEARCH should succeed")
        .expect("ESEARCH response should be present");
    let SearchResponse::ESearch(esearch) = response else {
        panic!("expected ESEARCH response, got {response:?}");
    };
    assert!(esearch.uid);
    assert_eq!(esearch.all, None);
    assert_eq!(esearch.count, None);

    let legacy = timeout(TEST_TIMEOUT, client.uid_search("ALL"))
        .await
        .expect("uid_search timed out")
        .expect("bare ESEARCH compatibility conversion should succeed");
    assert_eq!(legacy, Vec::<u32>::new());

    let response = timeout(
        TEST_TIMEOUT,
        client.uid_search_response("RETURN (COUNT) ALL"),
    )
    .await
    .expect("uid_search_response timed out")
    .expect("COUNT-only UID ESEARCH should succeed")
    .expect("ESEARCH response should be present");
    let SearchResponse::ESearch(esearch) = response else {
        panic!("expected ESEARCH response, got {response:?}");
    };
    assert_eq!(esearch.all, None);
    assert_eq!(esearch.count, Some(7));
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn append_is_rejected_while_idle_is_active() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "IDLE").await;
        server
            .write_all(b"+ idling\r\n")
            .await
            .expect("failed to write continuation");
        let done = read_command(&mut server).await;
        assert_eq!(done, "DONE\r\n");
        server
            .write_all(format!("{tag} OK idle complete\r\n").as_bytes())
            .await
            .expect("failed to write idle completion");
    });

    timeout(TEST_TIMEOUT, client.idle_start())
        .await
        .expect("idle_start timed out")
        .expect("idle_start should succeed");
    let error = timeout(
        TEST_TIMEOUT,
        client.append("INBOX", &[], None, b"must not be sent"),
    )
    .await
    .expect("append timed out")
    .expect_err("append must reject commands during IDLE");
    assert!(matches!(error, Error::Protocol(_)));
    timeout(TEST_TIMEOUT, client.idle_stop())
        .await
        .expect("idle_stop timed out")
        .expect("idle_stop should succeed");
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn detailed_uid_move_preserves_events_and_copyuid() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "UID MOVE 1:4 \"Archive\"").await;
        let response = format!(
            "* 2 EXPUNGE\r\n* 9 EXISTS\r\n* 1 FETCH (UID 42 FLAGS (\\Seen))\r\n* CAPABILITY IMAP4rev2 MOVE\r\n* ENABLED CONDSTORE\r\n{tag} OK [COPYUID 77 1:4 101:104] moved\r\n"
        );
        server
            .write_all(response.as_bytes())
            .await
            .expect("failed to write UID MOVE response");
    });

    let sequence = SequenceSet::parse("1:4").expect("valid sequence set");
    let operation = timeout(TEST_TIMEOUT, client.uid_move_detailed(&sequence, "Archive"))
        .await
        .expect("uid_move timed out")
        .expect("uid_move should succeed");

    assert_eq!(operation.value, ());
    assert_eq!(
        operation.metadata.copy_uid(),
        Some(CopyUid {
            uid_validity: 77,
            source_uids: "1:4".into(),
            destination_uids: "101:104".into(),
        })
    );
    assert_eq!(operation.metadata.expunge_sequence_numbers(), vec![2]);

    let events = operation.metadata.events();
    assert_eq!(events.len(), 5);
    assert_eq!(events[0], UntaggedResponse::Expunge(2));
    assert_eq!(events[1], UntaggedResponse::Exists(9));
    assert!(
        matches!(&events[2], UntaggedResponse::Fetch(fetch) if fetch.sequence_number == 1
            && fetch.items.contains(&FetchItem::Uid(42))
            && fetch.items.contains(&FetchItem::Flags(vec![Flag::Seen])))
    );
    assert_eq!(
        events[3],
        UntaggedResponse::Capability(vec!["IMAP4rev2".into(), "MOVE".into()])
    );
    assert_eq!(
        events[4],
        UntaggedResponse::Enabled(vec!["CONDSTORE".into()])
    );
    assert!(client.supports_capability("MOVE"));
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn detailed_uid_expunge_exposes_expunge_values_as_sequence_numbers() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "UID EXPUNGE 30:31").await;
        server
            .write_all(format!("* 2 EXPUNGE\r\n* 1 EXPUNGE\r\n{tag} OK expunged\r\n").as_bytes())
            .await
            .expect("failed to write UID EXPUNGE response");
    });

    let uid_set = SequenceSet::parse("30:31").expect("valid UID set");
    let operation = timeout(TEST_TIMEOUT, client.uid_expunge_detailed(&uid_set))
        .await
        .expect("uid_expunge timed out")
        .expect("uid_expunge should succeed");

    assert_eq!(operation.value, vec![2, 1]);
    assert_eq!(operation.metadata.expunge_sequence_numbers(), vec![2, 1]);
    assert_eq!(
        operation.metadata.events(),
        &[UntaggedResponse::Expunge(2), UntaggedResponse::Expunge(1),]
    );
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn detailed_append_and_copy_expose_appenduid_and_copyuid() {
    let payload: &[u8] = b"Subject: metadata\r\n\r\nbody";
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let expected = format!("APPEND \"INBOX\" {{{}}}", payload.len());
        let tag = expect_command(&mut server, &expected).await;
        server
            .write_all(b"* 8 EXISTS\r\n+ send it\r\n")
            .await
            .expect("failed to write APPEND continuation");
        let mut received = vec![0_u8; payload.len() + 2];
        server
            .read_exact(&mut received)
            .await
            .expect("failed to read APPEND payload");
        assert_eq!(&received[..payload.len()], payload);
        assert_eq!(&received[payload.len()..], b"\r\n");
        server
            .write_all(format!("{tag} OK [APPENDUID 91 42] appended\r\n").as_bytes())
            .await
            .expect("failed to write APPEND completion");

        let tag = expect_command(&mut server, "COPY 1:4 \"Archive\"").await;
        server
            .write_all(format!("{tag} OK [COPYUID 91 1:4 201:204] copied\r\n").as_bytes())
            .await
            .expect("failed to write COPY completion");
    });

    let append = timeout(
        TEST_TIMEOUT,
        client.append_detailed("INBOX", &[], None, payload),
    )
    .await
    .expect("append timed out")
    .expect("append should succeed");
    assert_eq!(
        append.metadata.append_uid(),
        Some(AppendUid {
            uid_validity: 91,
            uid: 42,
        })
    );
    assert_eq!(append.metadata.events(), &[UntaggedResponse::Exists(8)]);

    let sequence = SequenceSet::parse("1:4").expect("valid sequence set");
    let copy = timeout(TEST_TIMEOUT, client.copy_detailed(&sequence, "Archive"))
        .await
        .expect("copy timed out")
        .expect("copy should succeed");
    assert_eq!(
        copy.metadata.copy_uid(),
        Some(CopyUid {
            uid_validity: 91,
            source_uids: "1:4".into(),
            destination_uids: "201:204".into(),
        })
    );
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn fatal_untagged_bye_fails_command_and_poisons_connection() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "NOOP").await;
        server
            .write_all(format!("* BYE server shutting down\r\n{tag} OK too late\r\n").as_bytes())
            .await
            .expect("failed to write BYE response");
        no_client_bytes_arrive(&mut server, Duration::from_millis(100)).await
    });

    let error = timeout(TEST_TIMEOUT, client.noop_detailed())
        .await
        .expect("noop timed out")
        .expect_err("fatal BYE must fail the command");
    match error {
        Error::Protocol(message) => assert!(message.contains("BYE")),
        other => panic!("expected protocol error, got {other:?}"),
    }

    let error = timeout(TEST_TIMEOUT, client.execute("NOOP"))
        .await
        .expect("second execute timed out")
        .expect_err("a BYE-poisoned connection must reject later commands locally");
    assert!(matches!(error, Error::Protocol(_)));
    assert!(
        server_task.await.expect("server task panicked"),
        "no later command bytes may be sent after fatal BYE"
    );
}

#[tokio::test]
async fn logout_bye_is_metadata_but_still_closes_connection() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "LOGOUT").await;
        server
            .write_all(format!("* BYE logging out\r\n{tag} OK logout complete\r\n").as_bytes())
            .await
            .expect("failed to write LOGOUT response");
        no_client_bytes_arrive(&mut server, Duration::from_millis(100)).await
    });

    let operation = timeout(TEST_TIMEOUT, client.logout_detailed())
        .await
        .expect("logout timed out")
        .expect("logout should succeed");
    assert!(operation.metadata.server_closed());
    assert_eq!(
        operation.metadata.events(),
        &[UntaggedResponse::Status {
            status: Status::Bye,
            code: None,
            text: "logging out".into(),
        }]
    );

    let error = timeout(TEST_TIMEOUT, client.execute("NOOP"))
        .await
        .expect("post-logout execute timed out")
        .expect_err("post-logout commands must fail locally");
    assert!(matches!(error, Error::Protocol(_)));
    assert!(
        server_task.await.expect("server task panicked"),
        "no later command bytes may be sent after LOGOUT BYE"
    );
}

#[tokio::test]
async fn search_variants_validate_esearch_uid_semantics() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "UID SEARCH ALL").await;
        server
            .write_all(format!("* ESEARCH ALL 2 COUNT 1\r\n{tag} OK search\r\n").as_bytes())
            .await
            .expect("failed to write non-UID ESEARCH response");

        let tag = expect_command(&mut server, "UID SEARCH ALL").await;
        server
            .write_all(format!("* ESEARCH UID ALL 2 COUNT 1\r\n{tag} OK search\r\n").as_bytes())
            .await
            .expect("failed to write UID ESEARCH response");

        let tag = expect_command(&mut server, "SEARCH ALL").await;
        server
            .write_all(format!("* ESEARCH UID ALL 3 COUNT 1\r\n{tag} OK search\r\n").as_bytes())
            .await
            .expect("failed to write UID-marked ESEARCH response");

        let tag = expect_command(&mut server, "SEARCH ALL").await;
        server
            .write_all(format!("* ESEARCH ALL 3 COUNT 1\r\n{tag} OK search\r\n").as_bytes())
            .await
            .expect("failed to write sequence ESEARCH response");
    });

    let error = timeout(TEST_TIMEOUT, client.uid_search("ALL"))
        .await
        .expect("uid_search timed out")
        .expect_err("UID SEARCH must reject ESEARCH without UID semantics");
    assert!(matches!(error, Error::UnexpectedResponse(_)));

    let uids = timeout(TEST_TIMEOUT, client.uid_search("ALL"))
        .await
        .expect("uid_search timed out")
        .expect("UID-marked ESEARCH should be accepted for UID SEARCH");
    assert_eq!(uids, vec![2]);

    let error = timeout(TEST_TIMEOUT, client.search("ALL"))
        .await
        .expect("search timed out")
        .expect_err("SEARCH must reject UID-marked ESEARCH");
    assert!(matches!(error, Error::UnexpectedResponse(_)));

    let sequence_numbers = timeout(TEST_TIMEOUT, client.search("ALL"))
        .await
        .expect("search timed out")
        .expect("unmarked ESEARCH should be accepted for SEARCH");
    assert_eq!(sequence_numbers, vec![3]);
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn uid_fetch_rejects_fetch_results_missing_implicit_uid() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "UID FETCH 1 (FLAGS)").await;
        server
            .write_all(format!("* 1 FETCH (FLAGS (\\Seen))\r\n{tag} OK fetch\r\n").as_bytes())
            .await
            .expect("failed to write UID-less FETCH response");

        let tag = expect_command(&mut server, "UID FETCH 2 (FLAGS)").await;
        server
            .write_all(
                format!("* 2 FETCH (UID 92 FLAGS (\\Seen))\r\n{tag} OK fetch\r\n").as_bytes(),
            )
            .await
            .expect("failed to write valid UID FETCH response");
    });

    let first = SequenceSet::parse("1").expect("valid sequence set");
    let error = timeout(TEST_TIMEOUT, client.uid_fetch(&first, "(FLAGS)"))
        .await
        .expect("uid_fetch timed out")
        .expect_err("UID FETCH must reject a result without its implicit UID item");
    assert!(matches!(error, Error::UnexpectedResponse(_)));

    let second = SequenceSet::parse("2").expect("valid sequence set");
    let fetched = timeout(TEST_TIMEOUT, client.uid_fetch(&second, "(FLAGS)"))
        .await
        .expect("uid_fetch timed out")
        .expect("UID FETCH with implicit UID should succeed");
    assert_eq!(fetched.len(), 1);
    assert!(fetched[0].items.contains(&FetchItem::Uid(92)));
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn queued_idle_events_are_not_misattributed_to_the_next_command() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "IDLE").await;
        server
            .write_all(b"* 3 EXISTS\r\n+ idling\r\n")
            .await
            .expect("failed to write IDLE startup responses");

        let done = read_command(&mut server).await;
        assert_eq!(done, "DONE\r\n");
        server
            .write_all(format!("* 2 EXPUNGE\r\n{tag} OK idle complete\r\n").as_bytes())
            .await
            .expect("failed to write IDLE completion");

        let tag = expect_command(&mut server, "NOOP").await;
        server
            .write_all(format!("* 5 EXISTS\r\n{tag} OK noop\r\n").as_bytes())
            .await
            .expect("failed to write NOOP response");
    });

    timeout(TEST_TIMEOUT, client.idle_start())
        .await
        .expect("idle_start timed out")
        .expect("idle_start should succeed");
    assert_eq!(client.pending_event_count(), 1);

    timeout(TEST_TIMEOUT, client.idle_stop())
        .await
        .expect("idle_stop timed out")
        .expect("idle_stop should succeed");
    assert_eq!(client.pending_event_count(), 2);

    let noop = timeout(TEST_TIMEOUT, client.noop_detailed())
        .await
        .expect("noop timed out")
        .expect("noop should succeed");
    assert_eq!(
        noop.metadata.events(),
        &[UntaggedResponse::Exists(5)],
        "queued IDLE events must not be prepended to the next command's metadata"
    );
    assert_eq!(client.pending_event_count(), 2);
    assert_eq!(
        client.take_pending_events(),
        vec![UntaggedResponse::Exists(3), UntaggedResponse::Expunge(2)]
    );
    assert_eq!(client.pending_event_count(), 0);
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn bye_during_idle_is_fatal_instead_of_an_ordinary_event() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let _tag = expect_command(&mut server, "IDLE").await;
        server
            .write_all(b"+ idling\r\n* BYE server restarting\r\n")
            .await
            .expect("failed to write IDLE BYE");
        no_client_bytes_arrive(&mut server, Duration::from_millis(100)).await
    });

    timeout(TEST_TIMEOUT, client.idle_start())
        .await
        .expect("idle_start timed out")
        .expect("idle_start should succeed");
    let error = timeout(TEST_TIMEOUT, client.idle_next())
        .await
        .expect("idle_next timed out")
        .expect_err("BYE during IDLE must be fatal");
    assert!(matches!(error, Error::Protocol(_)));

    let error = timeout(TEST_TIMEOUT, client.execute("NOOP"))
        .await
        .expect("post-BYE execute timed out")
        .expect_err("post-BYE commands must fail locally");
    assert!(matches!(error, Error::Protocol(_)));
    assert!(
        server_task.await.expect("server task panicked"),
        "no command or DONE bytes may be sent after fatal BYE"
    );
}

#[tokio::test]
async fn idle_stop_detailed_returns_completion_events_without_queuing() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "IDLE").await;
        server
            .write_all(b"+ idling\r\n")
            .await
            .expect("failed to write IDLE continuation");
        let done = read_command(&mut server).await;
        assert_eq!(done, "DONE\r\n");
        server
            .write_all(format!("* 4 EXPUNGE\r\n{tag} OK idle complete\r\n").as_bytes())
            .await
            .expect("failed to write IDLE completion");
    });

    timeout(TEST_TIMEOUT, client.idle_start())
        .await
        .expect("idle_start timed out")
        .expect("idle_start should succeed");
    let operation = timeout(TEST_TIMEOUT, client.idle_stop_detailed())
        .await
        .expect("idle_stop timed out")
        .expect("idle_stop should succeed");
    assert_eq!(operation.metadata.events(), &[UntaggedResponse::Expunge(4)]);
    assert_eq!(client.pending_event_count(), 0);
    server_task.await.expect("server task panicked");
}

fn configured_client(config: ClientConfig) -> (Client, DuplexStream) {
    let (client_side, server_side) = duplex(64 * 1024);
    (
        Client::from_stream_with_config(Box::new(client_side) as BoxedStream, config),
        server_side,
    )
}

#[tokio::test]
async fn command_timeout_poisons_the_connection() {
    let config = ClientConfig {
        command_timeout: Some(Duration::from_millis(20)),
        ..ClientConfig::default()
    };
    let (mut client, mut server) = configured_client(config);
    assert_eq!(client.command_timeout(), config.command_timeout);

    let server_task = tokio::spawn(async move {
        let _tag = expect_command(&mut server, "NOOP").await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    });

    let error = timeout(TEST_TIMEOUT, client.noop())
        .await
        .expect("outer NOOP wait timed out")
        .expect_err("a stalled command must hit the configured timeout");
    assert!(matches!(error, Error::Timeout(_)));

    let error = timeout(TEST_TIMEOUT, client.execute("NOOP"))
        .await
        .expect("post-timeout NOOP timed out")
        .expect_err("a command timeout must poison the connection");
    assert!(matches!(error, Error::Protocol(_)));
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn append_timeout_includes_streaming_the_literal() {
    let config = ClientConfig {
        command_timeout: Some(Duration::from_millis(20)),
        ..ClientConfig::default()
    };
    let (mut client, mut server) = configured_client(config);
    let mut reader = PendingReader;

    let server_task = tokio::spawn(async move {
        let _tag = expect_command(&mut server, "APPEND \"INBOX\" {8}").await;
        server
            .write_all(b"+ send the message\r\n")
            .await
            .expect("failed to write APPEND continuation");
        tokio::time::sleep(Duration::from_millis(100)).await;
    });

    let error = timeout(
        TEST_TIMEOUT,
        client.append_streaming("INBOX", &[], None, 8, &mut reader),
    )
    .await
    .expect("outer APPEND wait timed out")
    .expect_err("a blocked streaming APPEND must hit the command timeout");
    assert!(matches!(error, Error::Timeout(_)));

    let error = timeout(TEST_TIMEOUT, client.execute("NOOP"))
        .await
        .expect("post-timeout NOOP timed out")
        .expect_err("an APPEND timeout must poison the connection");
    assert!(matches!(error, Error::Protocol(_)));
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn authenticate_timeout_poisons_the_connection() {
    let config = ClientConfig {
        command_timeout: Some(Duration::from_millis(20)),
        ..ClientConfig::default()
    };
    let (mut client, mut server) = configured_client(config);

    let server_task = tokio::spawn(async move {
        let _tag = expect_command(&mut server, "AUTHENTICATE PLAIN").await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    });

    let error = timeout(
        TEST_TIMEOUT,
        client.authenticate_plain(None, "user", "password"),
    )
    .await
    .expect("outer AUTHENTICATE wait timed out")
    .expect_err("a stalled AUTHENTICATE exchange must hit the command timeout");
    assert!(matches!(error, Error::Timeout(_)));

    let error = timeout(TEST_TIMEOUT, client.execute("NOOP"))
        .await
        .expect("post-timeout NOOP timed out")
        .expect_err("an AUTHENTICATE timeout must poison the connection");
    assert!(matches!(error, Error::Protocol(_)));
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn idle_start_timeout_poisons_the_connection() {
    let config = ClientConfig {
        command_timeout: Some(Duration::from_millis(20)),
        ..ClientConfig::default()
    };
    let (mut client, mut server) = configured_client(config);

    let server_task = tokio::spawn(async move {
        let _tag = expect_command(&mut server, "IDLE").await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    });

    let error = timeout(TEST_TIMEOUT, client.idle_start())
        .await
        .expect("outer IDLE startup wait timed out")
        .expect_err("stalled IDLE startup must hit the command timeout");
    assert!(matches!(error, Error::Timeout(_)));

    let error = timeout(TEST_TIMEOUT, client.execute("NOOP"))
        .await
        .expect("post-timeout NOOP timed out")
        .expect_err("an IDLE startup timeout must poison the connection");
    assert!(matches!(error, Error::Protocol(_)));
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn idle_silence_timeout_is_nonfatal_and_does_not_consume_wire_bytes() {
    let config = ClientConfig {
        command_timeout: Some(Duration::from_millis(500)),
        idle_timeout: Some(Duration::from_millis(20)),
        ..ClientConfig::default()
    };
    let (mut client, mut server) = configured_client(config);
    assert_eq!(client.idle_timeout(), config.idle_timeout);
    let (mut event_tx, mut event_rx) = duplex(1);

    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "IDLE").await;
        server
            .write_all(b"+ idling\r\n")
            .await
            .expect("failed to write IDLE continuation");
        let mut signal = [0_u8; 1];
        event_rx
            .read_exact(&mut signal)
            .await
            .expect("client must trigger the delayed IDLE event");
        server
            .write_all(b"* 2 EXISTS\r\n")
            .await
            .expect("failed to write IDLE event");
        let done = read_command(&mut server).await;
        assert_eq!(done, "DONE\r\n");
        server
            .write_all(format!("{tag} OK idle complete\r\n").as_bytes())
            .await
            .expect("failed to write IDLE completion");
    });

    timeout(TEST_TIMEOUT, client.idle_start())
        .await
        .expect("idle_start timed out")
        .expect("idle_start should succeed");

    let error = timeout(TEST_TIMEOUT, client.idle_next())
        .await
        .expect("outer idle_next wait timed out")
        .expect_err("silent IDLE must hit the configured idle timeout");
    assert!(matches!(error, Error::Timeout(_)));
    event_tx
        .write_all(&[1])
        .await
        .expect("server task must still be waiting to send the IDLE event");

    let event = timeout(TEST_TIMEOUT, client.idle_next())
        .await
        .expect("idle_next after silence timed out")
        .expect("IDLE must remain usable after a silence timeout");
    assert_eq!(event, UntaggedResponse::Exists(2));

    timeout(TEST_TIMEOUT, client.idle_stop())
        .await
        .expect("idle_stop timed out")
        .expect("idle_stop should succeed after a nonfatal silence timeout");
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn idle_stop_timeout_poisons_the_connection() {
    let (mut client, mut server) = client_pair();
    client.set_command_timeout(Some(Duration::from_millis(500)));

    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "IDLE").await;
        server
            .write_all(b"+ idling\r\n")
            .await
            .expect("failed to write IDLE continuation");
        let done = read_command(&mut server).await;
        assert_eq!(done, "DONE\r\n");
        let _tag = tag;
        tokio::time::sleep(Duration::from_millis(100)).await;
    });

    timeout(TEST_TIMEOUT, client.idle_start())
        .await
        .expect("idle_start timed out")
        .expect("idle_start should succeed");
    client.set_command_timeout(Some(Duration::from_millis(20)));

    let error = timeout(TEST_TIMEOUT, client.idle_stop())
        .await
        .expect("outer IDLE shutdown wait timed out")
        .expect_err("stalled IDLE shutdown must hit the command timeout");
    assert!(matches!(error, Error::Timeout(_)));

    let error = timeout(TEST_TIMEOUT, client.execute("NOOP"))
        .await
        .expect("post-timeout NOOP timed out")
        .expect_err("an IDLE shutdown timeout must poison the connection");
    assert!(matches!(error, Error::Protocol(_)));
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn connect_timeout_covers_waiting_for_the_server_greeting() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("failed to bind loopback listener");
    let port = listener
        .local_addr()
        .expect("listener must have a local address")
        .port();

    let server_task = tokio::spawn(async move {
        let (_socket, _) = listener.accept().await.expect("accept failed");
        tokio::time::sleep(Duration::from_millis(100)).await;
    });

    let config = ClientConfig {
        connect_timeout: Some(Duration::from_millis(20)),
        ..ClientConfig::default()
    };
    let result = timeout(
        TEST_TIMEOUT,
        Client::connect_plaintext_with_config("127.0.0.1", port, config),
    )
    .await
    .expect("outer connect wait timed out");
    let error = match result {
        Ok(_) => panic!("a missing greeting must hit the connect timeout"),
        Err(error) => error,
    };
    assert!(matches!(error, Error::Timeout(_)));
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn connect_config_applies_response_limits_to_the_greeting() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("failed to bind loopback listener");
    let port = listener
        .local_addr()
        .expect("listener must have a local address")
        .port();

    let server_task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept failed");
        socket
            .write_all(b"* OK this greeting is intentionally longer than the configured response limit\r\n")
            .await
            .expect("failed to write greeting");
    });

    let config = ClientConfig {
        connect_timeout: Some(Duration::from_millis(500)),
        protocol_limits: ProtocolLimits::default()
            .with_max_logical_response_bytes(32)
            .expect("non-zero response limit should be valid"),
        ..ClientConfig::default()
    };
    let result = timeout(
        TEST_TIMEOUT,
        Client::connect_plaintext_with_config("127.0.0.1", port, config),
    )
    .await
    .expect("connect timed out externally");
    let error = match result {
        Ok(_) => panic!("the configured response limit must apply to the greeting"),
        Err(error) => error,
    };
    assert!(matches!(error, Error::Protocol(_)));
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn qresync_select_and_condstore_modifiers_use_typed_sync_data() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "SELECT \"INBOX\" (QRESYNC (77 12345 41:42))").await;
        server
            .write_all(
                format!(
                    "* FLAGS (\\Seen)\r\n* 2 EXISTS\r\n* OK [UIDVALIDITY 77] validity\r\n* OK [HIGHESTMODSEQ 200] highest\r\n* VANISHED (EARLIER) 41\r\n{tag} OK [READ-WRITE] selected\r\n"
                )
                .as_bytes(),
            )
            .await
            .expect("failed to write SELECT response");

        let tag = expect_command(
            &mut server,
            "UID FETCH 1:* (FLAGS) (CHANGEDSINCE 12345 VANISHED)",
        )
        .await;
        server
            .write_all(
                format!(
                    "* 1 FETCH (UID 42 FLAGS (\\Seen) MODSEQ (300))\r\n* VANISHED 300:305\r\n{tag} OK fetched\r\n"
                )
                .as_bytes(),
            )
            .await
            .expect("failed to write FETCH response");

        let tag = expect_command(
            &mut server,
            "UID STORE 1:2 (UNCHANGEDSINCE 96) +FLAGS.SILENT (\\Seen)",
        )
        .await;
        server
            .write_all(
                format!("* OK [HIGHESTMODSEQ 300] advanced\r\n{tag} OK [MODIFIED 2] modified\r\n")
                    .as_bytes(),
            )
            .await
            .expect("failed to write STORE response");
    });

    let selection = QResyncSelection {
        uid_validity: 77,
        highest_modseq: 12345,
        known_uids: Some(SequenceSet::parse("41:42").unwrap()),
        sequence_match_data: None,
    };
    let selected = timeout(
        TEST_TIMEOUT,
        client.select_qresync_detailed("INBOX", &selection),
    )
    .await
    .expect("select timed out")
    .expect("select should succeed");
    assert_eq!(selected.value.uid_validity, Some(77));
    assert_eq!(selected.value.highest_modseq, Some(200));
    assert_eq!(selected.value.modseq_supported, Some(true));
    assert_eq!(
        client
            .selected_mailbox_state()
            .and_then(|state| state.highest_modseq),
        Some(200)
    );
    assert!(selected.metadata.events().iter().any(|event| {
        matches!(
            event,
            UntaggedResponse::Vanished(Vanished { earlier: true, uids })
                if uids.as_str() == "41"
        )
    }));

    let sequence = SequenceSet::parse("1:*").unwrap();
    let fetched = timeout(
        TEST_TIMEOUT,
        client.uid_fetch_changedsince_detailed(&sequence, "(FLAGS)", 12345, true),
    )
    .await
    .expect("fetch timed out")
    .expect("fetch should succeed");
    assert_eq!(fetched.value.len(), 1);
    assert!(fetched.value[0].items.contains(&FetchItem::ModSeq(300)));
    assert!(fetched.metadata.events().iter().any(|event| {
        matches!(
            event,
            UntaggedResponse::Vanished(Vanished { earlier: false, uids })
                if uids.as_str() == "300:305"
        )
    }));

    let store_sequence = SequenceSet::parse("1:2").unwrap();
    let stored = timeout(
        TEST_TIMEOUT,
        client.uid_store_unchangedsince_detailed(&store_sequence, 96, "+FLAGS.SILENT", &["\\Seen"]),
    )
    .await
    .expect("store timed out")
    .expect("store should succeed");
    assert_eq!(stored.metadata.modified(), Some("2"));
    assert_eq!(
        client
            .selected_mailbox_state()
            .and_then(|state| state.highest_modseq),
        Some(300)
    );
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn conditional_store_conflict_preserves_modified_response_code() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(
            &mut server,
            "STORE 1:2 (UNCHANGEDSINCE 96) +FLAGS.SILENT (\\Seen)",
        )
        .await;
        server
            .write_all(format!("{tag} NO [MODIFIED 2] conflict\r\n").as_bytes())
            .await
            .expect("failed to write STORE response");
    });

    let sequence = SequenceSet::parse("1:2").unwrap();
    let error = timeout(
        TEST_TIMEOUT,
        client.store_unchangedsince(&sequence, 96, "+FLAGS.SILENT", &["\\Seen"]),
    )
    .await
    .expect("store timed out")
    .expect_err("conflicting conditional STORE should fail");
    match error {
        Error::CommandFailed {
            status,
            response_code,
            ..
        } => {
            assert_eq!(status, "NO");
            assert_eq!(response_code, Some(ResponseCode::Modified("2".into())));
        }
        other => panic!("expected command failure, got {other:?}"),
    }
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn check_and_lsub_are_serialized_and_typed() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "CHECK").await;
        server
            .write_all(format!("{tag} OK checkpoint complete\r\n").as_bytes())
            .await
            .expect("failed to write CHECK response");

        let tag = expect_command(&mut server, "LSUB \"\" \"*\"").await;
        server
            .write_all(
                format!("* LSUB (\\HasNoChildren) \"/\" \"INBOX\"\r\n{tag} OK lsub done\r\n")
                    .as_bytes(),
            )
            .await
            .expect("failed to write LSUB response");
    });

    timeout(TEST_TIMEOUT, client.check())
        .await
        .expect("check timed out")
        .expect("check should succeed");
    let mailboxes = timeout(TEST_TIMEOUT, client.lsub("", "*"))
        .await
        .expect("lsub timed out")
        .expect("lsub should succeed");
    assert_eq!(mailboxes.len(), 1);
    assert_eq!(mailboxes[0].name, "INBOX");
    assert_eq!(mailboxes[0].delimiter, Some('/'));
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn failed_select_no_clears_selected_mailbox_state_but_bad_preserves_it() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "SELECT \"INBOX\"").await;
        server
            .write_all(
                format!("* 1 EXISTS\r\n* OK [UIDVALIDITY 77] validity\r\n{tag} OK selected\r\n")
                    .as_bytes(),
            )
            .await
            .expect("failed to write SELECT response");

        let tag = expect_command(&mut server, "SELECT \"Missing\"").await;
        server
            .write_all(format!("{tag} NO no such mailbox\r\n").as_bytes())
            .await
            .expect("failed to write NO response");

        let tag = expect_command(&mut server, "SELECT \"INBOX\"").await;
        server
            .write_all(
                format!("* 1 EXISTS\r\n* OK [UIDVALIDITY 88] validity\r\n{tag} OK selected\r\n")
                    .as_bytes(),
            )
            .await
            .expect("failed to write second SELECT response");

        let tag = expect_command(&mut server, "SELECT \"Malformed\"").await;
        server
            .write_all(format!("{tag} BAD command not understood\r\n").as_bytes())
            .await
            .expect("failed to write BAD response");
    });

    timeout(TEST_TIMEOUT, client.select("INBOX"))
        .await
        .expect("select timed out")
        .expect("select should succeed");
    assert!(client.selected_mailbox_state().is_some());

    let error = timeout(TEST_TIMEOUT, client.select("Missing"))
        .await
        .expect("select timed out")
        .expect_err("missing mailbox should fail");
    assert!(matches!(error, Error::CommandFailed { .. }));
    assert!(client.selected_mailbox_state().is_none());

    timeout(TEST_TIMEOUT, client.select("INBOX"))
        .await
        .expect("select timed out")
        .expect("select should succeed");
    timeout(TEST_TIMEOUT, client.select("Malformed"))
        .await
        .expect("select timed out")
        .expect_err("malformed selection should fail");
    assert_eq!(
        client
            .selected_mailbox_state()
            .and_then(|state| state.uid_validity),
        Some(88)
    );
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn select_modseq_state_survives_any_response_code_order() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "SELECT \"INBOX\"").await;
        server
            .write_all(
                format!(
                    "* OK [HIGHESTMODSEQ 200] high\r\n* OK [UIDVALIDITY 77] validity\r\n{tag} OK selected\r\n"
                )
                .as_bytes(),
            )
            .await
            .expect("failed to write SELECT response");
    });

    timeout(TEST_TIMEOUT, client.select("INBOX"))
        .await
        .expect("select timed out")
        .expect("select should succeed");
    let state = client
        .selected_mailbox_state()
        .expect("selected state should exist");
    assert_eq!(state.uid_validity, Some(77));
    assert_eq!(state.highest_modseq, Some(200));
    assert_eq!(state.modseq_supported, Some(true));
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn streaming_fetch_observes_mailbox_state_events() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "SELECT \"INBOX\"").await;
        server
            .write_all(format!("* 1 EXISTS\r\n{tag} OK selected\r\n").as_bytes())
            .await
            .expect("failed to write SELECT response");

        let tag = expect_command(&mut server, "FETCH 1 (UID BODY.PEEK[])").await;
        server
            .write_all(
                format!(
                    "* OK [HIGHESTMODSEQ 300] advanced\r\n* 1 FETCH (UID 42 BODY[] {{5}}\r\nhello)\r\n{tag} OK fetched\r\n"
                )
                .as_bytes(),
            )
            .await
            .expect("failed to write FETCH response");
    });

    timeout(TEST_TIMEOUT, client.select("INBOX"))
        .await
        .expect("select timed out")
        .expect("select should succeed");
    let sequence = SequenceSet::parse("1").unwrap();
    timeout(
        TEST_TIMEOUT,
        client.fetch_streaming(&sequence, "(UID BODY.PEEK[])", |_| Ok(())),
    )
    .await
    .expect("fetch timed out")
    .expect("streaming fetch should succeed");
    assert_eq!(
        client
            .selected_mailbox_state()
            .and_then(|state| state.highest_modseq),
        Some(300)
    );
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn logout_is_terminal_even_without_untagged_bye() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "LOGOUT").await;
        server
            .write_all(format!("{tag} OK logout completed\r\n").as_bytes())
            .await
            .expect("failed to write LOGOUT response");
    });

    timeout(TEST_TIMEOUT, client.logout())
        .await
        .expect("logout timed out")
        .expect("logout should succeed");
    let error = timeout(TEST_TIMEOUT, client.noop())
        .await
        .expect("noop timed out")
        .expect_err("connection must be unusable after LOGOUT");
    assert!(matches!(error, Error::Protocol(_)));
    server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn append_rejection_before_literal_still_observes_mailbox_events() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "SELECT \"INBOX\"").await;
        server
            .write_all(format!("* 1 EXISTS\r\n{tag} OK selected\r\n").as_bytes())
            .await
            .expect("failed to write SELECT response");

        let tag = expect_command(&mut server, "APPEND \"INBOX\" {5}").await;
        server
            .write_all(
                format!("* OK [HIGHESTMODSEQ 300] advanced\r\n{tag} NO append rejected\r\n")
                    .as_bytes(),
            )
            .await
            .expect("failed to write APPEND rejection");
    });

    timeout(TEST_TIMEOUT, client.select("INBOX"))
        .await
        .expect("select timed out")
        .expect("select should succeed");
    let error = timeout(TEST_TIMEOUT, client.append("INBOX", &[], None, b"hello"))
        .await
        .expect("append timed out")
        .expect_err("APPEND should be rejected");
    assert!(matches!(error, Error::CommandFailed { .. }));
    assert_eq!(
        client
            .selected_mailbox_state()
            .and_then(|state| state.highest_modseq),
        Some(300)
    );
    server_task.await.expect("server task panicked");
}
