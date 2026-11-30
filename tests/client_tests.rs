use imap_rs::transport::{BoxedStream, BufferedStream, read_logical_response};
use imap_rs::{
    Client, Error, FetchItem, Flag, ResponseCode, SequenceSet, Status, StatusItem, UntaggedResponse,
};
use pretty_assertions::assert_eq;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufStream, DuplexStream, duplex};
use tokio::time::timeout;

const TEST_TIMEOUT: Duration = Duration::from_secs(2);

fn client_pair() -> (Client, DuplexStream) {
    let (client_side, server_side) = duplex(64 * 1024);
    (
        Client::from_stream(Box::new(client_side) as BoxedStream),
        server_side,
    )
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

async fn read_command(server: &mut DuplexStream) -> String {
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

async fn expect_command(server: &mut DuplexStream, expected_args: &str) -> String {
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
async fn logical_response_accepts_non_synchronizing_literal_markers() {
    for marker in [b"{3+}".as_slice(), b"{3-}".as_slice()] {
        let mut wire = b"* X ".to_vec();
        wire.extend_from_slice(marker);
        wire.extend_from_slice(b"\r\nabc!\r\n");

        let response = logical_response_from_bytes(&wire)
            .await
            .expect("non-synchronizing literal should parse");
        assert_eq!(response, wire);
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
            Error::CommandFailed { status, text } => {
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
async fn authenticate_plain_sends_sasl_initial_response() {
    let (mut client, mut server) = client_pair();
    let server_task = tokio::spawn(async move {
        let tag = expect_command(&mut server, "AUTHENTICATE PLAIN AHVzZXIAcGFzcw==").await;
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
