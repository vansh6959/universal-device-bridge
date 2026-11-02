//! M1 transfer tests: the real protocol between a sender and the receiver rules.
//!
//! Every test drives actual frames over an authenticated framing session and
//! asserts on what lands on disk. A receiver must publish a file only after its
//! own SHA-256 of the received bytes matches the sender's declared digest, and a
//! refused transfer must leave nothing that could be mistaken for a complete file.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::io::duplex;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use udb_net::transfer::{
    receive_announced_file, receive_file, sanitize_transfer_name, send_transfer, TransferRequest,
    TransferStage,
};
use udb_net::{
    client_config, server_config, server_name, sha256_hex, Inbound, NetError, Session, TlsIdentity,
    MAX_ROUTED_CHUNK_BYTES,
};
use udb_proto::messages::{
    TransferAcceptPayload, TransferBeginPayload, TransferCompletePayload, TransferCreditPayload,
    TransferResultPayload,
};
use udb_proto::{Chunk, Envelope, MessageType};

/// Short enough that a test can prove the sender does not hang forever.
const SHORT: Duration = Duration::from_millis(400);
const LONG: Duration = Duration::from_secs(20);

type Client = Session<tokio_rustls::client::TlsStream<tokio::io::DuplexStream>>;
type Server = Session<tokio_rustls::server::TlsStream<tokio::io::DuplexStream>>;

async fn tls_pair() -> (Client, Server) {
    let server_id = TlsIdentity::generate().unwrap();
    let (client_io, server_io) = duplex(64 * 1024);
    let acceptor = TlsAcceptor::from(server_config(&server_id).unwrap());
    let connector =
        TlsConnector::from(client_config(std::slice::from_ref(&server_id.ca_der)).unwrap());
    let (srv, cli) = tokio::join!(
        acceptor.accept(server_io),
        connector.connect(server_name(), client_io)
    );
    (Session::new(cli.unwrap()), Session::new(srv.unwrap()))
}

fn write_temp(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let p = dir.join(name);
    std::fs::File::create(&p).unwrap().write_all(bytes).unwrap();
    p
}

/// Deterministic pseudo-random bytes: real binary content, no text-like runs.
fn binary_payload(len: usize) -> Vec<u8> {
    let mut state: u64 = 0x2545_F491_4F6C_DD1D;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % 256) as u8
        })
        .collect()
}

fn request(stream_id: u64, path: &Path, chunk_size: u32) -> TransferRequest {
    TransferRequest {
        stream_id,
        path: path.to_path_buf(),
        chunk_size,
        resume_from: 0,
        accept_timeout: LONG,
        result_timeout: LONG,
    }
}

fn silent(_: &udb_net::transfer::TransferProgress) {}

// ---------------------------------------------------------------------------
// Hand-built protocol frames, so each receiver rule can be tested on its own.
// ---------------------------------------------------------------------------

fn begin_frame(
    stream_id: u64,
    name: &str,
    declared_size: u64,
    chunk_size: u32,
    sha: &str,
) -> Envelope {
    let p = TransferBeginPayload {
        stream_id,
        name: name.to_string(),
        size: declared_size,
        chunk_size,
        file_sha256: sha.to_string(),
        resume_from: 0,
        mime: None,
    };
    Envelope::new(
        MessageType::TransferBegin,
        format!("begin-{stream_id}"),
        0,
        serde_json::to_value(&p).unwrap(),
    )
}

/// A legacy peer's acceptance: no window, so the sender streams everything it has
/// and flow control is not in play. This is what an M1 or M2 receiver answers.
fn accept_frame(stream_id: u64, accepted: bool, reason: Option<&str>) -> Envelope {
    accept_frame_window(stream_id, accepted, reason, 0)
}

fn accept_frame_window(
    stream_id: u64,
    accepted: bool,
    reason: Option<&str>,
    window_chunks: u64,
) -> Envelope {
    let p = TransferAcceptPayload {
        stream_id,
        accepted,
        reason: reason.map(str::to_string),
        window_chunks,
    };
    Envelope::new(
        MessageType::TransferAccept,
        format!("accept-{stream_id}"),
        0,
        serde_json::to_value(&p).unwrap(),
    )
}

fn complete_frame(stream_id: u64, sha: &str) -> Envelope {
    Envelope::new(
        MessageType::TransferComplete,
        format!("complete-{stream_id}"),
        0,
        serde_json::to_value(TransferCompletePayload {
            stream_id,
            file_sha256: sha.to_string(),
        })
        .unwrap(),
    )
}

/// The receiver's answer, hand-built for tests that play the receiving side.
fn result_frame(stream_id: u64, verified: bool, sha: &str, bytes: u64) -> Envelope {
    Envelope::new(
        MessageType::TransferResult,
        format!("result-{stream_id}"),
        0,
        serde_json::to_value(TransferResultPayload {
            stream_id,
            verified,
            expected_sha256: sha.to_string(),
            actual_sha256: sha.to_string(),
            received_bytes: bytes,
            message: "verified".into(),
        })
        .unwrap(),
    )
}

async fn read_begin(s: &mut Server) -> TransferBeginPayload {
    let env = s.next_envelope().await.unwrap();
    assert_eq!(env.kind, MessageType::TransferBegin);
    serde_json::from_value(env.payload).unwrap()
}

async fn read_accept(s: &mut Client) -> TransferAcceptPayload {
    let env = s.next_envelope().await.unwrap();
    assert_eq!(
        env.kind,
        MessageType::TransferAccept,
        "the gate must answer"
    );
    serde_json::from_value(env.payload).unwrap()
}

async fn read_result(s: &mut Client) -> TransferResultPayload {
    let env = s.next_envelope().await.unwrap();
    assert_eq!(env.kind, MessageType::TransferResult);
    serde_json::from_value(env.payload).unwrap()
}

/// Everything a refusal must leave behind: no published file, no partial file.
fn assert_left_nothing(dir: &Path, stem: &str) {
    let leftovers: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(stem))
        .collect();
    assert!(
        leftovers.is_empty(),
        "a refused transfer left {leftovers:?} behind for {stem}"
    );
}

/// Nothing file-shaped may cross before the receiver says yes. A dead or idle
/// socket is fine here - it is the absence of chunks that is being asserted, and
/// a transport error is that absence, not a violation of it.
async fn assert_no_chunk(s: &mut Server, wait: Duration) {
    match tokio::time::timeout(wait, s.next_inbound()).await {
        Err(_) => {}
        Ok(Ok(Inbound::Data(c))) => panic!("a chunk of {} bytes crossed the gate", c.data.len()),
        Ok(Ok(Inbound::Control(e))) => panic!("unexpected control frame {:?}", e.kind),
        Ok(Err(_)) => {}
    }
}

// ---------------------------------------------------------------------------
// The gate: no file byte crosses before the receiver accepts.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn no_file_byte_crosses_before_the_receiver_accepts() {
    let dir = tempfile::tempdir().unwrap();
    let payload = b"hello android".to_vec();
    let src = write_temp(dir.path(), "greeting.txt", &payload);
    let (mut client, mut server) = tls_pair().await;

    let send = {
        let r = request(11, &src, 4096);
        tokio::spawn(async move { send_transfer(&mut client, &r, &mut silent).await })
    };

    let b = read_begin(&mut server).await;
    assert_eq!(b.stream_id, 11);
    assert_eq!(b.size, payload.len() as u64);
    assert_eq!(
        b.file_sha256,
        sha256_hex(&payload),
        "metadata must be complete"
    );

    // The sender has the bytes and the digest and must still be holding them.
    assert_no_chunk(&mut server, Duration::from_millis(250)).await;

    server
        .send_envelope(&accept_frame(11, true, None))
        .await
        .unwrap();
    match server.next_inbound().await.unwrap() {
        Inbound::Data(c) => assert_eq!(c.data, payload),
        Inbound::Control(e) => panic!("expected the first chunk, got {:?}", e.kind),
    }
    server
        .send_envelope(&result_frame(
            11,
            true,
            &sha256_hex(&payload),
            payload.len() as u64,
        ))
        .await
        .unwrap();
    let report = send.await.unwrap().unwrap();
    assert!(report.verified);
}

#[tokio::test]
async fn a_declined_transfer_sends_no_bytes_and_names_the_reason() {
    let dir = tempfile::tempdir().unwrap();
    let src = write_temp(dir.path(), "private.txt", b"do not send me");
    let (mut client, mut server) = tls_pair().await;

    let send = {
        let r = request(12, &src, 4096);
        tokio::spawn(async move { send_transfer(&mut client, &r, &mut silent).await })
    };
    read_begin(&mut server).await;
    server
        .send_envelope(&accept_frame(12, false, Some("user declined")))
        .await
        .unwrap();

    let text = send.await.unwrap().unwrap_err().to_string();
    assert!(
        text.contains("user declined"),
        "reason must reach the sender: {text}"
    );
    assert_no_chunk(&mut server, Duration::from_millis(200)).await;
}

#[tokio::test]
async fn a_sender_that_never_hears_back_times_out_instead_of_hanging() {
    let dir = tempfile::tempdir().unwrap();
    let src = write_temp(dir.path(), "ignored.txt", b"nobody answers");
    let (mut client, mut server) = tls_pair().await;
    let mut req = request(13, &src, 4096);
    req.accept_timeout = SHORT;

    let mut sink = silent;
    let err = tokio::join!(send_transfer(&mut client, &req, &mut sink), async {
        // Read the begin frame so it is buffered on the peer side, then say nothing.
        let _ = read_begin(&mut server).await;
        tokio::time::sleep(Duration::from_secs(5)).await;
    },)
    .0
    .unwrap_err();
    assert!(
        matches!(err, NetError::Timeout),
        "expected a timeout, got {err:?}"
    );
}

// ---------------------------------------------------------------------------
// Success paths: two independent digests must agree.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_small_text_file_transfers_and_both_digests_match() {
    let dir = tempfile::tempdir().unwrap();
    let payload = "transfer over the authenticated session\n"
        .repeat(40)
        .into_bytes();
    let src = write_temp(dir.path(), "note.txt", &payload);
    let dest = dir.path().join("note.txt");
    let (mut client, mut server) = tls_pair().await;
    let r = request(1, &src, 8 * 1024);
    let mut sink = silent;
    let (sent, got) = tokio::join!(
        send_transfer(&mut client, &r, &mut sink),
        receive_file(&mut server, &dest),
    );
    let report = sent.unwrap();
    let received = got.unwrap();

    assert_eq!(report.sha256, sha256_hex(&payload));
    assert_eq!(
        received.sha256, report.sha256,
        "both sides must agree independently"
    );
    assert!(report.verified, "the receiver's verdict must be verified");
    assert_eq!(
        report.received_sha256, report.sha256,
        "the result must carry the receiver's digest"
    );
    assert_eq!(received.size, payload.len() as u64);
    assert_eq!(std::fs::read(&received.path).unwrap(), payload);
    assert_left_nothing(dir.path(), "note.txt.part");
}

#[tokio::test]
async fn an_empty_file_transfers_and_verifies() {
    let dir = tempfile::tempdir().unwrap();
    let src = write_temp(dir.path(), "empty.bin", b"");
    let dest = dir.path().join("empty.bin");
    let (mut client, mut server) = tls_pair().await;
    let r = request(2, &src, 8 * 1024);
    let mut sink = silent;
    let (sent, got) = tokio::join!(
        send_transfer(&mut client, &r, &mut sink),
        receive_file(&mut server, &dest),
    );
    let report = sent.unwrap();
    let received = got.unwrap();
    assert_eq!(report.size, 0);
    assert_eq!(
        received.sha256, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "the published digest of the empty input"
    );
    assert_eq!(report.sha256, received.sha256);
    assert!(report.verified);
    assert_eq!(std::fs::read(&received.path).unwrap(), Vec::<u8>::new());
}

#[tokio::test]
async fn an_announced_transfer_is_received_and_reports_real_progress() {
    // The entry point the desktop application uses: the offer has already been
    // shown to a human, so this starts from the metadata and reports the bytes it
    // has actually written.
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("announced.bin");
    let payload: Vec<u8> = (0..40_000u32).map(|i| (i % 131) as u8).collect();
    let sha = sha256_hex(&payload);
    let (mut client, mut server) = tls_pair().await;

    let begin = udb_proto::messages::TransferBeginPayload {
        stream_id: 60,
        name: "announced.bin".into(),
        size: payload.len() as u64,
        chunk_size: 8 * 1024,
        file_sha256: sha.clone(),
        resume_from: 0,
        mime: None,
    };
    let mut marks: Vec<u64> = Vec::new();
    let mut note = |done: u64| marks.push(done);
    let (_, recv_res) = tokio::join!(
        async {
            for (seq, piece) in payload.chunks(8 * 1024).enumerate() {
                let offset = seq as u64 * 8 * 1024;
                let last = (offset as usize + piece.len()) == payload.len();
                client
                    .send_chunk(&Chunk::new(60, seq as u64, offset, piece.to_vec(), last))
                    .await
                    .unwrap();
            }
            client
                .send_envelope(&complete_frame(60, &sha))
                .await
                .unwrap();
        },
        receive_announced_file(
            &mut server,
            &begin,
            &dest,
            udb_net::DEFAULT_IDLE_TIMEOUT,
            &mut note,
        ),
    );
    let received = recv_res.unwrap();
    assert_eq!(received.sha256, sha);
    assert_eq!(received.size, payload.len() as u64);
    assert_eq!(marks.len(), 5, "one report per chunk: {marks:?}");
    assert_eq!(*marks.last().unwrap(), payload.len() as u64);
    assert_eq!(std::fs::read(&received.path).unwrap(), payload);
}

#[tokio::test]
async fn an_announced_empty_file_is_published_after_verification() {
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("nothing.bin");
    let (mut client, mut server) = tls_pair().await;
    let empty_sha = sha256_hex(b"");
    let begin = udb_proto::messages::TransferBeginPayload {
        stream_id: 61,
        name: "nothing.bin".into(),
        size: 0,
        chunk_size: 4096,
        file_sha256: empty_sha.clone(),
        resume_from: 0,
        mime: None,
    };

    let mut drop_note = |_done: u64| {};
    let (_, recv_res) = tokio::join!(
        async {
            client
                .send_chunk(&Chunk::new(61, 0, 0, Vec::new(), true))
                .await
                .unwrap();
            client
                .send_envelope(&complete_frame(61, &empty_sha))
                .await
                .unwrap();
        },
        receive_announced_file(
            &mut server,
            &begin,
            &dest,
            udb_net::DEFAULT_IDLE_TIMEOUT,
            &mut drop_note,
        ),
    );
    let received = recv_res.unwrap();
    assert_eq!(received.sha256, empty_sha);
    assert_eq!(received.size, 0);
    assert!(received.path.exists());
}

#[tokio::test]
async fn an_announced_file_whose_sender_vanished_stops_waiting_and_publishes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("never-arrives.bin");
    let (mut client, mut server) = tls_pair().await;
    let begin = udb_proto::messages::TransferBeginPayload {
        stream_id: 66,
        name: "never-arrives.bin".into(),
        size: 4,
        chunk_size: 4096,
        file_sha256: sha256_hex(b"1234"),
        resume_from: 0,
        mime: None,
    };

    // The offer was accepted, so this side is committed to receiving - and the
    // sender then says nothing at all. Waiting forever would keep the session's
    // receive queue claimed by a transfer that will never produce a byte.
    let mut drop_note = |_done: u64| {};
    let recv_res = receive_announced_file(&mut server, &begin, &dest, SHORT, &mut drop_note).await;
    let err = recv_res.unwrap_err();
    assert!(matches!(err, NetError::Timeout), "got {err:?}");
    assert!(!dest.exists(), "a timed-out receive must publish nothing");
    assert!(
        dir.path()
            .read_dir()
            .unwrap()
            .filter_map(|e| e.ok())
            .count()
            == 0,
        "not even a staged file may survive"
    );
    // The peer is told twice: first that this side said yes, then that the file
    // it promised never came. Reading both keeps the sender from guessing.
    let gate = client.next_envelope().await.unwrap();
    assert_eq!(gate.kind, MessageType::TransferAccept);
    let verdict = client.next_envelope().await.unwrap();
    assert_eq!(verdict.kind, MessageType::TransferResult);
    assert_eq!(
        verdict.payload.get("verified").and_then(|v| v.as_bool()),
        Some(false)
    );
}

#[tokio::test]
async fn a_chunk_from_another_stream_is_ignored_and_never_written() {
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("crossed.bin");
    let payload = b"1234".to_vec();
    let sha = sha256_hex(&payload);
    let (mut client, mut server) = tls_pair().await;
    let begin = udb_proto::messages::TransferBeginPayload {
        stream_id: 62,
        name: "crossed.bin".into(),
        size: payload.len() as u64,
        chunk_size: 4096,
        file_sha256: sha.clone(),
        resume_from: 0,
        mime: None,
    };

    let mut drop_note = |_done: u64| {};
    let (_, recv_res) = tokio::join!(
        async {
            // A chunk belonging to a different stream, arriving on this session:
            // the leftover of a transfer the sender gave up on. Failing the
            // accepted stream over it used to poison every later transfer on the
            // same session, so it is dropped and counted instead.
            client
                .send_chunk(&Chunk::new(99, 0, 0, b"XXXX".to_vec(), true))
                .await
                .unwrap();
            client
                .send_chunk(&Chunk::new(62, 0, 0, payload.clone(), true))
                .await
                .unwrap();
            client.send_envelope(&complete_frame(62, &sha)).await.unwrap();
        },
        receive_announced_file(
            &mut server,
            &begin,
            &dest,
            udb_net::DEFAULT_IDLE_TIMEOUT,
            &mut drop_note,
        ),
    );
    let received = recv_res.expect("a foreign chunk must not fail this transfer");
    assert_eq!(received.size, 4, "only the accepted stream's bytes are kept");
    assert_eq!(received.sha256, sha);
    assert_eq!(std::fs::read(&received.path).unwrap(), payload);
}

#[tokio::test]
async fn a_file_that_is_an_exact_multiple_of_the_read_buffer_hashes_whole() {
    // 128 KiB at a 64 KiB chunk size: two whole buffer reads and no short read.
    // A digest pass that stops at a buffer boundary looks identical on a small
    // file, so this is the case that catches it.
    let dir = tempfile::tempdir().unwrap();
    let payload: Vec<u8> = (0..128 * 1024).map(|i| (i % 251) as u8).collect();
    let src = write_temp(dir.path(), "twice.bin", &payload);
    let dest = dir.path().join("twice.bin");
    let (mut client, mut server) = tls_pair().await;
    let r = request(5, &src, 64 * 1024);
    let mut sink = silent;

    let (sent, got) = tokio::join!(
        send_transfer(&mut client, &r, &mut sink),
        receive_file(&mut server, &dest),
    );
    let report = sent.unwrap();
    let received = got.unwrap();
    assert_eq!(
        report.sha256,
        sha256_hex(&payload),
        "the declared digest must cover the file"
    );
    assert_eq!(
        received.sha256,
        sha256_hex(&payload),
        "so must the receiver's own"
    );
    assert_eq!(report.size, payload.len() as u64);
}

#[tokio::test]
async fn a_one_megabyte_binary_file_transfers_and_verifies() {
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(1024 * 1024);
    let src = write_temp(dir.path(), "meg.bin", &payload);
    let dest = dir.path().join("meg.bin");
    let (mut client, mut server) = tls_pair().await;

    let mut stages = Vec::new();
    let mut high_water = 0u64;
    let mut note = |p: &udb_net::TransferProgress| {
        assert!(p.bytes_sent >= high_water, "progress went backwards");
        high_water = p.bytes_sent;
        assert_eq!(
            p.total_bytes,
            payload.len() as u64,
            "total must be the real size"
        );
        if !stages.contains(&p.stage) {
            stages.push(p.stage);
        }
    };
    let r = request(3, &src, 64 * 1024);
    let (sent, got) = tokio::join!(
        send_transfer(&mut client, &r, &mut note),
        receive_file(&mut server, &dest),
    );
    let report = sent.unwrap();
    let received = got.unwrap();

    assert_eq!(report.sha256, sha256_hex(&payload));
    assert_eq!(received.sha256, report.sha256);
    assert_eq!(high_water, payload.len() as u64, "every byte reported sent");
    assert!(
        stages.contains(&TransferStage::AwaitingAccept),
        "stages: {stages:?}"
    );
    assert!(stages.contains(&TransferStage::Streaming));
    assert_eq!(std::fs::read(&received.path).unwrap(), payload);
}

// ---------------------------------------------------------------------------
// Receiver rules. Each must refuse, and refuse without leaving anything usable.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_tampered_chunk_is_refused_and_nothing_is_published() {
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("tampered.bin");
    let payload = b"0123456789".to_vec();
    let sha = sha256_hex(&payload);
    // Same declared digest, different bytes: the per-chunk digest must catch it.
    let mut tampered = Chunk::new(21, 0, 0, payload.clone(), true);
    tampered.data[3] ^= 0xFF;

    let (mut client, mut server) = tls_pair().await;
    let (_, recv_res) = tokio::join!(
        async {
            client
                .send_envelope(&begin_frame(
                    21,
                    "tampered.bin",
                    payload.len() as u64,
                    4096,
                    &sha,
                ))
                .await
                .unwrap();
            read_accept(&mut client).await;
            client.send_chunk(&tampered).await.unwrap();
        },
        receive_file(&mut server, &dest),
    );
    let err = recv_res.unwrap_err();
    assert!(matches!(err, NetError::Integrity), "got {err:?}");
    assert!(!dest.exists());
    assert_left_nothing(dir.path(), "tampered.bin");
}

#[tokio::test]
async fn a_wrong_expected_hash_is_refused_after_the_whole_file_arrives() {
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("wronghash.bin");
    let payload = b"content".to_vec();
    let lie = sha256_hex(b"some other content entirely");
    let (mut client, mut server) = tls_pair().await;

    let (_, recv_res) = tokio::join!(
        async {
            client
                .send_envelope(&begin_frame(
                    22,
                    "wronghash.bin",
                    payload.len() as u64,
                    4096,
                    &lie,
                ))
                .await
                .unwrap();
            read_accept(&mut client).await;
            client
                .send_chunk(&Chunk::new(22, 0, 0, payload.clone(), true))
                .await
                .unwrap();
            client
                .send_envelope(&complete_frame(22, &lie))
                .await
                .unwrap();
        },
        receive_file(&mut server, &dest),
    );
    let err = recv_res.unwrap_err();
    assert!(matches!(err, NetError::Integrity), "got {err:?}");
    assert!(!dest.exists());
    assert_left_nothing(dir.path(), "wronghash.bin");
}

#[tokio::test]
async fn a_duplicate_chunk_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("dupchunk.bin");
    let (a, b) = (vec![1u8; 8], vec![2u8; 8]);
    let payload = [a.as_slice(), b.as_slice()].concat();
    let sha = sha256_hex(&payload);
    let (mut client, mut server) = tls_pair().await;

    let (_, recv_res) = tokio::join!(
        async {
            client
                .send_envelope(&begin_frame(
                    23,
                    "dupchunk.bin",
                    payload.len() as u64,
                    8,
                    &sha,
                ))
                .await
                .unwrap();
            read_accept(&mut client).await;
            let first = Chunk::new(23, 0, 0, a.clone(), false);
            client.send_chunk(&first).await.unwrap();
            // The same chunk again: the receiver has already moved past offset 0.
            client.send_chunk(&first).await.unwrap();
        },
        receive_file(&mut server, &dest),
    );
    let err = recv_res.unwrap_err();
    assert!(matches!(err, NetError::Integrity), "got {err:?}");
    assert_left_nothing(dir.path(), "dupchunk.bin");
}

#[tokio::test]
async fn a_wrong_sequence_number_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("badseq.bin");
    let payload = vec![8u8; 16];
    let sha = sha256_hex(&payload);
    let (mut client, mut server) = tls_pair().await;

    let (_, recv_res) = tokio::join!(
        async {
            client
                .send_envelope(&begin_frame(
                    34,
                    "badseq.bin",
                    payload.len() as u64,
                    8,
                    &sha,
                ))
                .await
                .unwrap();
            read_accept(&mut client).await;
            client
                .send_chunk(&Chunk::new(34, 0, 0, vec![8u8; 8], false))
                .await
                .unwrap();
            // Offset is the next byte, but the sequence number skips ahead: the
            // two counters must agree, or a renumbered frame could overwrite.
            client
                .send_chunk(&Chunk::new(34, 9, 8, vec![8u8; 8], true))
                .await
                .unwrap();
            client
                .send_envelope(&complete_frame(34, &sha))
                .await
                .unwrap();
        },
        receive_file(&mut server, &dest),
    );
    let err = recv_res.unwrap_err();
    assert!(matches!(err, NetError::Integrity), "got {err:?}");
    assert_left_nothing(dir.path(), "badseq.bin");
}

#[tokio::test]
async fn a_wrong_offset_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("badoffset.bin");
    let payload = vec![7u8; 16];
    let sha = sha256_hex(&payload);
    let (mut client, mut server) = tls_pair().await;

    let (_, recv_res) = tokio::join!(
        async {
            client
                .send_envelope(&begin_frame(
                    24,
                    "badoffset.bin",
                    payload.len() as u64,
                    8,
                    &sha,
                ))
                .await
                .unwrap();
            read_accept(&mut client).await;
            client
                .send_chunk(&Chunk::new(24, 0, 0, vec![7u8; 8], false))
                .await
                .unwrap();
            // Right sequence number, but the offset skips a byte.
            client
                .send_chunk(&Chunk::new(24, 1, 9, vec![7u8; 7], true))
                .await
                .unwrap();
            client
                .send_envelope(&complete_frame(24, &sha))
                .await
                .unwrap();
        },
        receive_file(&mut server, &dest),
    );
    let err = recv_res.unwrap_err();
    assert!(matches!(err, NetError::Integrity), "got {err:?}");
    assert_left_nothing(dir.path(), "badoffset.bin");
}

#[tokio::test]
async fn a_stray_chunk_from_another_stream_does_not_poison_the_transfer() {
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("wrongstream.bin");
    let payload = vec![9u8; 4];
    let sha = sha256_hex(&payload);
    let (mut client, mut server) = tls_pair().await;

    let (_, recv_res) = tokio::join!(
        async {
            client
                .send_envelope(&begin_frame(
                    25,
                    "wrongstream.bin",
                    payload.len() as u64,
                    8,
                    &sha,
                ))
                .await
                .unwrap();
            read_accept(&mut client).await;
            // Another transfer's stream on this session, then this one's own byte.
            client
                .send_chunk(&Chunk::new(999, 0, 0, payload.clone(), true))
                .await
                .unwrap();
            client
                .send_chunk(&Chunk::new(25, 0, 0, payload.clone(), true))
                .await
                .unwrap();
            client.send_envelope(&complete_frame(25, &sha)).await.unwrap();
        },
        receive_file(&mut server, &dest),
    );
    let received = recv_res.expect("a foreign stream must not end this transfer");
    assert_eq!(received.sha256, sha);
    assert_eq!(std::fs::read(&received.path).unwrap(), payload);
}

#[tokio::test]
async fn fewer_bytes_than_declared_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("short.bin");
    let declared = vec![3u8; 64];
    let sha = sha256_hex(&declared);
    let (mut client, mut server) = tls_pair().await;

    let (_, recv_res) = tokio::join!(
        async {
            // Declares 64 bytes but sends 8: the size on the wire is not trusted.
            client
                .send_envelope(&begin_frame(26, "short.bin", 64, 8, &sha))
                .await
                .unwrap();
            read_accept(&mut client).await;
            client
                .send_chunk(&Chunk::new(26, 0, 0, vec![3u8; 8], true))
                .await
                .unwrap();
            client
                .send_envelope(&complete_frame(26, &sha))
                .await
                .unwrap();
        },
        receive_file(&mut server, &dest),
    );
    let err = recv_res.unwrap_err();
    assert!(matches!(err, NetError::Integrity), "got {err:?}");
    assert!(!dest.exists(), "a truncated file must not be published");
    assert_left_nothing(dir.path(), "short.bin");
}

#[tokio::test]
async fn a_chunk_larger_than_the_allowed_maximum_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("huge.bin");
    // The wire permits 8 MiB; this side refuses above its own bound.
    let big = vec![5u8; MAX_ROUTED_CHUNK_BYTES + 1];
    let sha = sha256_hex(&big);
    let (mut client, mut server) = tls_pair().await;

    let (_, recv_res) = tokio::join!(
        async {
            let size = big.len() as u64;
            client
                .send_envelope(&begin_frame(28, "huge.bin", size, big.len() as u32, &sha))
                .await
                .unwrap();
            read_accept(&mut client).await;
            client
                .send_chunk(&Chunk::new(28, 0, 0, big.clone(), true))
                .await
                .unwrap();
        },
        receive_file(&mut server, &dest),
    );
    let err = recv_res.unwrap_err();
    assert!(matches!(err, NetError::Integrity), "got {err:?}");
    assert_left_nothing(dir.path(), "huge.bin");
}

#[tokio::test]
async fn a_transfer_cancelled_by_the_sender_publishes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("cancelled.bin");
    let payload = vec![6u8; 16];
    let sha = sha256_hex(&payload);
    let (mut client, mut server) = tls_pair().await;

    let (_, recv_res) = tokio::join!(
        async {
            client
                .send_envelope(&begin_frame(
                    33,
                    "cancelled.bin",
                    payload.len() as u64,
                    8,
                    &sha,
                ))
                .await
                .unwrap();
            read_accept(&mut client).await;
            client
                .send_chunk(&Chunk::new(33, 0, 0, vec![6u8; 8], false))
                .await
                .unwrap();
            client
                .send_envelope(&Envelope::new(
                    MessageType::TransferCancel,
                    "cancel-33",
                    0,
                    serde_json::json!({ "stream_id": 33u64 }),
                ))
                .await
                .unwrap();
        },
        receive_file(&mut server, &dest),
    );
    let err = recv_res.unwrap_err();
    assert!(matches!(err, NetError::Denied(_)), "got {err:?}");
    assert!(!dest.exists());
    assert_left_nothing(dir.path(), "cancelled.bin");
}

// ---------------------------------------------------------------------------
// Names and collisions.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_name_can_never_escape_the_destination_directory() {
    assert_eq!(sanitize_transfer_name("../../etc/passwd"), "passwd");
    assert_eq!(
        sanitize_transfer_name("..\\..\\windows\\system32\\x.dll"),
        "x.dll"
    );
    assert_eq!(sanitize_transfer_name("a/b/c.txt"), "c.txt");
    assert_eq!(sanitize_transfer_name("/absolute/name.bin"), "name.bin");
    assert_eq!(sanitize_transfer_name("."), "file.bin");
    assert_eq!(sanitize_transfer_name(".."), "file.bin");
    assert_eq!(sanitize_transfer_name(""), "file.bin");
    assert_eq!(sanitize_transfer_name("good name.txt"), "good name.txt");
    let weird = sanitize_transfer_name("bad\tname\u{0}.bin");
    assert!(
        !weird.contains('\t') && !weird.contains('\u{0}'),
        "kept: {weird}"
    );

    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("safe.bin");
    let payload = b"x".to_vec();
    let sha = sha256_hex(&payload);
    let (mut client, mut server) = tls_pair().await;

    let (_, recv_res) = tokio::join!(
        async {
            client
                .send_envelope(&begin_frame(
                    29,
                    "../../../escape.txt",
                    payload.len() as u64,
                    8,
                    &sha,
                ))
                .await
                .unwrap();
            read_accept(&mut client).await;
            client
                .send_chunk(&Chunk::new(29, 0, 0, payload.clone(), true))
                .await
                .unwrap();
            client
                .send_envelope(&complete_frame(29, &sha))
                .await
                .unwrap();
        },
        receive_file(&mut server, &dest),
    );
    let received = recv_res.unwrap();
    let name = &received.name;
    assert!(
        !name.contains('/') && !name.contains('\\') && !name.contains(".."),
        "{name}"
    );
    assert!(
        received.path.starts_with(dir.path()),
        "written outside: {:?}",
        received.path
    );
}

#[tokio::test]
async fn an_existing_file_is_never_overwritten() {
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("collide.txt");
    std::fs::write(&dest, b"the original content").unwrap();
    let payload = b"the incoming content".to_vec();
    let sha = sha256_hex(&payload);
    let (mut client, mut server) = tls_pair().await;

    let (_, recv_res) = tokio::join!(
        async {
            client
                .send_envelope(&begin_frame(
                    30,
                    "collide.txt",
                    payload.len() as u64,
                    8,
                    &sha,
                ))
                .await
                .unwrap();
            read_accept(&mut client).await;
            client
                .send_chunk(&Chunk::new(30, 0, 0, payload.clone(), true))
                .await
                .unwrap();
            client
                .send_envelope(&complete_frame(30, &sha))
                .await
                .unwrap();
        },
        receive_file(&mut server, &dest),
    );
    let received = recv_res.unwrap();
    assert_eq!(
        std::fs::read(&dest).unwrap(),
        b"the original content",
        "original must survive"
    );
    assert_ne!(
        received.path, dest,
        "the incoming file must take a different name"
    );
    assert_eq!(std::fs::read(&received.path).unwrap(), payload);
}

// ---------------------------------------------------------------------------
// Interleaved control traffic and mid-transfer failure.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pings_between_chunks_do_not_interrupt_a_transfer() {
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("beat.bin");
    let payload = binary_payload(24 * 1024);
    let sha = sha256_hex(&payload);
    let (mut client, mut server) = tls_pair().await;

    let (_, recv_res) = tokio::join!(
        async {
            client
                .send_envelope(&begin_frame(
                    31,
                    "beat.bin",
                    payload.len() as u64,
                    8 * 1024,
                    &sha,
                ))
                .await
                .unwrap();
            read_accept(&mut client).await;
            let mut offset = 0u64;
            for (index, piece) in payload.chunks(8 * 1024).enumerate() {
                // A heartbeat ping lands in the middle of the file stream. Control
                // frames must be answered, not mistaken for a broken transfer.
                if index == 1 {
                    client
                        .send_envelope(&Envelope::new(
                            MessageType::Ping,
                            "p1",
                            0,
                            serde_json::json!({}),
                        ))
                        .await
                        .unwrap();
                    match client.next_inbound().await.unwrap() {
                        Inbound::Control(e) => {
                            assert_eq!(e.kind, MessageType::Pong, "receiver must answer pings")
                        }
                        Inbound::Data(_) => panic!("expected the pong"),
                    }
                }
                let last = (offset as usize + piece.len()) == payload.len();
                client
                    .send_chunk(&Chunk::new(31, index as u64, offset, piece.to_vec(), last))
                    .await
                    .unwrap();
                offset += piece.len() as u64;
            }
            client
                .send_envelope(&complete_frame(31, &sha))
                .await
                .unwrap();
            read_result(&mut client).await
        },
        receive_file(&mut server, &dest),
    );
    let received = recv_res.unwrap();
    assert_eq!(received.sha256, sha);
    assert_eq!(std::fs::read(&received.path).unwrap(), payload);
}

#[tokio::test]
async fn a_socket_closed_mid_transfer_reports_closed_and_publishes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("cut.bin");
    let payload = vec![4u8; 32 * 1024];
    let sha = sha256_hex(&payload);
    let (mut client, mut server) = tls_pair().await;

    let (_, recv_res) = tokio::join!(
        async {
            client
                .send_envelope(&begin_frame(
                    32,
                    "cut.bin",
                    payload.len() as u64,
                    8 * 1024,
                    &sha,
                ))
                .await
                .unwrap();
            read_accept(&mut client).await;
            client
                .send_chunk(&Chunk::new(32, 0, 0, vec![4u8; 8 * 1024], false))
                .await
                .unwrap();
            // The peer dies before the rest of the file arrives.
            drop(client);
            tokio::time::sleep(Duration::from_millis(100)).await;
        },
        receive_file(&mut server, &dest),
    );
    let err = recv_res.unwrap_err();
    // A peer that vanishes is a transport fact, not a corrupted file: the reason
    // reported must not send an operator hunting for a bad disk or a tampered
    // chunk. Rustls reports an abrupt close as an unexpected-EOF I/O error.
    assert!(
        !matches!(err, NetError::Integrity),
        "a dead peer must not read as an integrity failure: {err:?}"
    );
    assert!(
        matches!(err, NetError::Closed | NetError::Io(_)),
        "expected a transport failure, got {err:?}"
    );
    assert!(!dest.exists());
    assert_left_nothing(dir.path(), "cut.bin");
}

#[tokio::test]
async fn a_failed_transfer_leaves_the_session_usable_for_the_next_one() {
    let dir = tempfile::tempdir().unwrap();
    let (mut client, mut server) = tls_pair().await;

    // First transfer: declared size never arrives, so it must fail.
    let lie = sha256_hex(b"not what is sent");
    let bad = dir.path().join("bad.bin");
    let (_, first_recv) = tokio::join!(
        async {
            client
                .send_envelope(&begin_frame(40, "bad.bin", 64, 8, &lie))
                .await
                .unwrap();
            read_accept(&mut client).await;
            client
                .send_chunk(&Chunk::new(40, 0, 0, vec![1u8; 8], true))
                .await
                .unwrap();
            client
                .send_envelope(&complete_frame(40, &lie))
                .await
                .unwrap();
        },
        receive_file(&mut server, &bad),
    );
    assert!(first_recv.is_err(), "the bad transfer must fail");

    // The same session must still carry a good transfer afterwards.
    let payload = b"still works".to_vec();
    let src = write_temp(dir.path(), "again.txt", &payload);
    let again = dir.path().join("again.txt");
    let r = request(41, &src, 8 * 1024);
    let mut sink = silent;
    let (sent, got) = tokio::join!(
        send_transfer(&mut client, &r, &mut sink),
        receive_file(&mut server, &again),
    );
    let report = sent.unwrap();
    let received = got.unwrap();
    assert!(report.verified);
    assert_eq!(received.sha256, report.sha256);
    assert_eq!(std::fs::read(&received.path).unwrap(), payload);
}

// ---------------------------------------------------------------------------
// M3 flow control: the receiver decides how far ahead the sender may get, and
// a byte is never dropped to make room for another one.
// ---------------------------------------------------------------------------

fn credit_frame(stream_id: u64, chunks: u64) -> Envelope {
    Envelope::new(
        MessageType::TransferCredit,
        format!("credit-{stream_id}-{chunks}"),
        0,
        serde_json::to_value(TransferCreditPayload { stream_id, chunks }).unwrap(),
    )
}

fn cancel_frame(stream_id: u64) -> Envelope {
    Envelope::new(
        MessageType::TransferCancel,
        format!("cancel-{stream_id}"),
        0,
        serde_json::json!({ "stream_id": stream_id }),
    )
}

async fn next_chunk(s: &mut Server) -> Chunk {
    match s.next_inbound().await.unwrap() {
        Inbound::Data(c) => c,
        Inbound::Control(e) => panic!("expected a chunk, got {:?}", e.kind),
    }
}

#[tokio::test]
async fn a_sender_holds_at_the_window_until_the_receiver_grants_credit() {
    let dir = tempfile::tempdir().unwrap();
    // Six chunks with a window of two: the receiver must never be handed a third
    // before it has said it made room.
    let payload = binary_payload(48);
    let sha = sha256_hex(&payload);
    let src = write_temp(dir.path(), "paced.bin", &payload);
    let (mut client, mut server) = tls_pair().await;

    let send = {
        let r = request(70, &src, 8);
        tokio::spawn(async move { send_transfer(&mut client, &r, &mut silent).await })
    };
    read_begin(&mut server).await;
    server.send_envelope(&accept_frame_window(70, true, None, 2)).await.unwrap();

    assert_eq!(next_chunk(&mut server).await.seq, 0);
    assert_eq!(next_chunk(&mut server).await.seq, 1);
    assert_no_chunk(&mut server, Duration::from_millis(300)).await;

    // Room made releases exactly that much, and no more.
    server.send_envelope(&credit_frame(70, 2)).await.unwrap();
    assert_eq!(next_chunk(&mut server).await.seq, 2);
    assert_eq!(next_chunk(&mut server).await.seq, 3);
    assert_no_chunk(&mut server, Duration::from_millis(300)).await;

    server.send_envelope(&credit_frame(70, 2)).await.unwrap();
    assert_eq!(next_chunk(&mut server).await.seq, 4);
    assert_eq!(next_chunk(&mut server).await.seq, 5);
    let done = match server.next_inbound().await.unwrap() {
        Inbound::Control(e) => e,
        Inbound::Data(_) => panic!("completion expected, another chunk arrived"),
    };
    assert_eq!(done.kind, MessageType::TransferComplete);
    server.send_envelope(&result_frame(70, true, &sha, 48)).await.unwrap();

    let report = send.await.unwrap().expect("the paced transfer must finish");
    assert!(report.verified);
    assert_eq!(report.bytes_sent, 48);
}

#[tokio::test]
async fn a_sender_that_gets_no_credit_fails_instead_of_hanging() {
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(64);
    let src = write_temp(dir.path(), "stalled.bin", &payload);
    let (mut client, mut server) = tls_pair().await;

    let r = {
        let mut r = request(71, &src, 8);
        // The credit wait is bounded like every other wait in a transfer.
        r.result_timeout = SHORT;
        r
    };
    let send = tokio::spawn(async move { send_transfer(&mut client, &r, &mut silent).await });
    read_begin(&mut server).await;
    server.send_envelope(&accept_frame_window(71, true, None, 1)).await.unwrap();
    // The window is taken by the first chunk and never released.
    next_chunk(&mut server).await;

    let err = send.await.unwrap().unwrap_err();
    assert!(matches!(err, NetError::Timeout), "expected a timeout, got {err:?}");
}

#[tokio::test]
async fn a_cancellation_releases_a_sender_waiting_for_room() {
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(64);
    let src = write_temp(dir.path(), "cancelled-while-blocked.bin", &payload);
    let (mut client, mut server) = tls_pair().await;

    let r = {
        let mut r = request(73, &src, 8);
        // Long on purpose: the test passes only if cancellation, not the clock, ends it.
        r.result_timeout = LONG;
        r
    };
    let send = tokio::spawn(async move { send_transfer(&mut client, &r, &mut silent).await });
    read_begin(&mut server).await;
    server.send_envelope(&accept_frame_window(73, true, None, 1)).await.unwrap();
    next_chunk(&mut server).await;
    server.send_envelope(&cancel_frame(73)).await.unwrap();

    let text = send.await.unwrap().unwrap_err().to_string();
    assert!(text.contains("cancelled"), "the cancel must reach the sender: {text}");
}

#[tokio::test]
async fn a_dead_socket_releases_a_sender_waiting_for_room() {
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(64);
    let src = write_temp(dir.path(), "peer-went-away.bin", &payload);
    let (mut client, mut server) = tls_pair().await;

    let r = {
        let mut r = request(74, &src, 8);
        r.result_timeout = LONG;
        r
    };
    let send = tokio::spawn(async move { send_transfer(&mut client, &r, &mut silent).await });
    read_begin(&mut server).await;
    server.send_envelope(&accept_frame_window(74, true, None, 1)).await.unwrap();
    next_chunk(&mut server).await;
    // The peer vanishes while this side is blocked on the window. Nothing may keep
    // the transfer alive past that.
    drop(server);

    let err = send.await.unwrap().unwrap_err();
    assert!(!matches!(err, NetError::Timeout), "must not sit in the wait: {err:?}");
}

#[tokio::test]
async fn the_receiver_grants_credit_as_it_consumes() {
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("granting.bin");
    // More chunks than the grant threshold, so the receiver has to speak up.
    let payload = binary_payload(8 * (udb_net::transfer::CREDIT_GRANT_CHUNKS as usize + 1));
    let sha = sha256_hex(&payload);
    let (mut client, mut server) = tls_pair().await;

    let mut note = |_done: u64| {};
    let begin = udb_proto::messages::TransferBeginPayload {
        stream_id: 72,
        name: "granting.bin".into(),
        size: payload.len() as u64,
        chunk_size: 8,
        file_sha256: sha.clone(),
        resume_from: 0,
        mime: None,
    };
    let (_, recv_res) = tokio::join!(
        async {
            let accepted = read_accept(&mut client).await;
            assert!(
                accepted.window_chunks > 0,
                "an accepting receiver must name its window"
            );
            for (seq, piece) in payload.chunks(8).enumerate() {
                let last = seq * 8 + piece.len() >= payload.len();
                client
                    .send_chunk(&Chunk::new(72, seq as u64, (seq * 8) as u64, piece.to_vec(), last))
                    .await
                    .unwrap();
            }
            client.send_envelope(&complete_frame(72, &sha)).await.unwrap();
        },
        receive_announced_file(&mut server, &begin, &dest, udb_net::DEFAULT_IDLE_TIMEOUT, &mut note),
    );
    let received = recv_res.expect("the file must arrive");
    assert_eq!(received.sha256, sha);

    // The receiver announced a window and then paid credit for what it consumed.
    let mut granted = 0u64;
    for _ in 0..6 {
        match client.next_inbound().await.unwrap() {
            Inbound::Control(e) if e.kind == MessageType::TransferCredit => {
                granted += serde_json::from_value::<TransferCreditPayload>(e.payload)
                    .unwrap()
                    .chunks;
            }
            Inbound::Control(other) => panic!("expected credit, got {:?}", other.kind),
            Inbound::Data(_) => continue,
        }
        if granted > 0 {
            break;
        }
    }
    assert_eq!(
        granted, udb_net::transfer::CREDIT_GRANT_CHUNKS,
        "a quarter of the window must come back as credit once consumed"
    );
}
