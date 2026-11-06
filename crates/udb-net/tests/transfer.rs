//! M1 transfer tests: the real protocol between a sender and the receiver rules.
//!
//! Every test drives actual fraXes over an authenticated framing session and
//! asserts on what lands on disk. A receiver must publish a file only after its
//! own SHA-256 of the received bytes matches the sender's declared digest, and a
//! refused transfer must leave nothing that could be mistaken for a complete file.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::io::duplex;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use udb_net::transfer::{
    receive_announced_file, receive_announced_file_with, receive_file, sanitize_transfer_name,
    send_transfer, ParkedReceive, ReceiveOptions, TransferControl, TransferRequest, TransferStage,
};
use udb_net::{
    client_config, server_config, server_name, sha256_hex, Inbound, NetError, Session, TlsIdentity,
    MAX_ROUTED_CHUNK_BYTES,
};
use udb_proto::messages::{
    TransferAcceptPayload, TransferBeginPayload, TransferCompletePayload, TransferCreditPayload,
    TransferPausePayload, TransferPausedPayload, TransferResultPayload, TransferResumePayload,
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
        control: None,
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
        // A test peer built like this one is an M3 device: it opens no epoch and
        // has nothing already held, which is exactly the shape M1 and M2 used.
        resume_from: 0,
        generation: None,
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
    credit_frame_epoch(stream_id, chunks, None)
}

/// The same grant, numbered the way an M4 receiver numbers its own grants: two
/// grants of the same size are two different frames, and only an exact repeat of
/// one of them is a duplicate.
fn credit_frame_numbered(stream_id: u64, chunks: u64, generation: u64, grant_no: u64) -> Envelope {
    Envelope::new(
        MessageType::TransferCredit,
        format!("credit-{stream_id}-{chunks}-{generation}-{grant_no}"),
        0,
        serde_json::to_value(TransferCreditPayload {
            stream_id,
            chunks,
            generation: Some(generation),
        })
        .unwrap(),
    )
}

/// A grant that names the epoch it belongs to, which is what an M4 receiver sends.
fn credit_frame_epoch(stream_id: u64, chunks: u64, generation: Option<u64>) -> Envelope {
    Envelope::new(
        MessageType::TransferCredit,
        format!("credit-{stream_id}-{chunks}-{}", generation.unwrap_or(0)),
        0,
        serde_json::to_value(TransferCreditPayload {
            stream_id,
            chunks,
            generation,
        })
        .unwrap(),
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

// ---------------------------------------------------------------------------
// M4 transfer control: a human can stop and restart an active transfer without
// weakening the epoch, the window, the byte order or the digest.
// ---------------------------------------------------------------------------

/// A control frame the peer expects to be numbered and answered.
fn accept_frame_epoch(stream_id: u64, window_chunks: u64, generation: u64) -> Envelope {
    accept_built(stream_id, true, None, window_chunks, 0, Some(generation))
}

/// The acceptance that resumes: it carries the receiver's own proven offset and the
/// epoch that follows the one being paused.
fn resume_accept_frame(
    stream_id: u64,
    resume_from: u64,
    window_chunks: u64,
    generation: u64,
) -> Envelope {
    accept_built(stream_id, true, None, window_chunks, resume_from, Some(generation))
}

fn accept_built(
    stream_id: u64,
    accepted: bool,
    reason: Option<&str>,
    window_chunks: u64,
    resume_from: u64,
    generation: Option<u64>,
) -> Envelope {
    Envelope::new(
        MessageType::TransferAccept,
        format!("accept-{stream_id}-{resume_from}-{}", generation.unwrap_or(0)),
        0,
        serde_json::to_value(TransferAcceptPayload {
            stream_id,
            accepted,
            reason: reason.map(str::to_string),
            window_chunks,
            resume_from,
            generation,
        })
        .unwrap(),
    )
}

fn pause_frame(stream_id: u64, generation: u64) -> Envelope {
    Envelope::new(
        MessageType::TransferPause,
        format!("pause-{stream_id}-{generation}"),
        0,
        serde_json::to_value(TransferPausePayload { stream_id, generation }).unwrap(),
    )
}

fn paused_frame(stream_id: u64, generation: u64, offset: u64) -> Envelope {
    pause_marker(MessageType::TransferPaused, stream_id, generation, offset)
}

fn pause_ok_frame(stream_id: u64, generation: u64, offset: u64) -> Envelope {
    pause_marker(MessageType::TransferPauseOk, stream_id, generation, offset)
}

fn pause_marker(
    kind: MessageType,
    stream_id: u64,
    generation: u64,
    offset: u64,
) -> Envelope {
    Envelope::new(
        kind,
        format!("pause-mark-{stream_id}-{generation}-{offset}"),
        0,
        serde_json::to_value(TransferPausedPayload { stream_id, generation, offset }).unwrap(),
    )
}

fn resume_frame(stream_id: u64, generation: u64) -> Envelope {
    Envelope::new(
        MessageType::TransferResume,
        format!("resume-{stream_id}-{generation}"),
        0,
        serde_json::to_value(TransferResumePayload { stream_id, generation }).unwrap(),
    )
}

fn begin_payload(
    stream_id: u64,
    name: &str,
    size: u64,
    chunk_size: u32,
    sha: &str,
    resume_from: u64,
) -> TransferBeginPayload {
    TransferBeginPayload {
        stream_id,
        name: name.to_string(),
        size,
        chunk_size,
        file_sha256: sha.to_string(),
        resume_from,
        mime: None,
    }
}

/// A request with this side's control handle attached, which is all a transfer needs
/// to become pausable.
fn request_controlled(
    stream_id: u64,
    path: &Path,
    chunk_size: u32,
    control: &TransferControl,
) -> TransferRequest {
    TransferRequest {
        control: Some(control.clone()),
        ..request(stream_id, path, chunk_size)
    }
}

/// Wait for the engine to reach a state, so a test asserts on the protocol's own
/// record rather than on a guess about scheduling.
async fn wait_until_stage(control: &TransferControl, want: TransferStage) {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while control.status().stage != want && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        control.status().stage,
        want,
        "the transfer never reached {want:?}; it is at {:?}",
        control.status()
    );
}

/// The engine's own definition of "the session is gone", spelled the way a test can
/// observe it: a queue that closed, or a TLS read that reached the end of the stream.
/// Both mean nobody is left to talk to, and both must interrupt rather than fail.
fn session_gone(e: &NetError) -> bool {
    match e {
        NetError::Closed => true,
        NetError::Io(io) => matches!(
            io.kind(),
            std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
        ),
        _ => false,
    }
}

async fn next_env<T>(s: &mut Session<T>) -> Envelope
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    match s.next_inbound().await.unwrap() {
        Inbound::Control(e) => e,
        Inbound::Data(c) => panic!("expected a control frame, got a chunk of {}", c.data.len()),
    }
}

/// The next frame that matters, skipping the credit grants and heartbeats a live
/// transfer also produces.
async fn next_interesting<T>(s: &mut Session<T>) -> Envelope
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    loop {
        match s.next_inbound().await.unwrap() {
            Inbound::Control(env) => match env.kind {
                MessageType::TransferCredit | MessageType::Ping | MessageType::Pong => continue,
                _ => return env,
            },
            Inbound::Data(c) => {
                panic!("expected a control frame, got a chunk of {}", c.data.len())
            }
        }
    }
}

async fn next_chunk_lenient<T>(s: &mut Session<T>) -> Chunk
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    loop {
        match s.next_inbound().await.unwrap() {
            Inbound::Data(c) => return c,
            Inbound::Control(env)
                if matches!(env.kind, MessageType::TransferCredit | MessageType::Ping) =>
            {
                continue;
            }
            Inbound::Control(env) => panic!("expected a chunk, got {:?}", env.kind),
        }
    }
}

/// Nothing at all crosses this gate for `wait`: no chunk, and no control frame
/// either. A silent transfer is only proven by listening for both.
async fn assert_quiet<T>(s: &mut Session<T>, wait: Duration)
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    match tokio::time::timeout(wait, s.next_inbound()).await {
        Err(_) => {}
        Ok(Ok(Inbound::Data(c))) => {
            panic!("a chunk of {} bytes crossed a transfer that should be still", c.data.len())
        }
        Ok(Ok(Inbound::Control(e))) => {
            panic!("a {:?} frame crossed a transfer that should be still", e.kind)
        }
        Ok(Err(_)) => {}
    }
}

#[tokio::test]
async fn a_pause_pressed_here_stops_the_sender_at_its_next_boundary() {
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(48);
    let sha = sha256_hex(&payload);
    let src = write_temp(dir.path(), "pause-here.bin", &payload);
    let control = TransferControl::new();
    let (mut client, mut server) = tls_pair().await;

    let r = request_controlled(80, &src, 8, &control);
    let send = tokio::spawn(async move { send_transfer(&mut client, &r, &mut silent).await });
    read_begin(&mut server).await;
    server
        .send_envelope(&accept_frame_epoch(80, 2, 1))
        .await
        .unwrap();
    assert_eq!(next_chunk(&mut server).await.seq, 0);
    assert_eq!(next_chunk(&mut server).await.seq, 1);

    // Two of six chunks are framed and the window is full; this is where a press
    // has to land, because the sender is parked waiting for room.
    control.pause();
    let request = next_env(&mut server).await;
    assert_eq!(request.kind, MessageType::TransferPause);
    assert_eq!(request.payload["generation"], 1);
    let marker = next_env(&mut server).await;
    assert_eq!(marker.kind, MessageType::TransferPaused);
    assert_eq!(
        marker.payload["offset"], 16,
        "the boundary is exactly the bytes framed onto the session"
    );
    assert_eq!(control.status().stage, TransferStage::Pausing);

    server
        .send_envelope(&pause_ok_frame(80, 1, 16))
        .await
        .unwrap();
    wait_until_stage(&control, TransferStage::Paused).await;
    assert_eq!(control.status().offset, 16);
    assert_eq!(control.status().generation, 1);
    assert_quiet(&mut server, Duration::from_millis(300)).await;

    control.resume();
    let resume = next_env(&mut server).await;
    assert_eq!(resume.kind, MessageType::TransferResume);
    assert_eq!(resume.payload["generation"], 1, "resumed from the epoch paused");
    server
        .send_envelope(&resume_accept_frame(80, 16, 2, 2))
        .await
        .unwrap();
    assert_eq!(
        next_chunk(&mut server).await.seq,
        2,
        "the sequence continues from the receiver's offset, not from zero"
    );
    assert_eq!(next_chunk(&mut server).await.seq, 3);
    server
        .send_envelope(&credit_frame_numbered(80, 2, 2, 1))
        .await
        .unwrap();
    assert_eq!(next_chunk(&mut server).await.seq, 4);
    assert_eq!(next_chunk(&mut server).await.seq, 5);
    let done = next_env(&mut server).await;
    assert_eq!(done.kind, MessageType::TransferComplete);
    server
        .send_envelope(&result_frame(80, true, &sha, 48))
        .await
        .unwrap();

    let report = send.await.unwrap().expect("the resumed transfer must finish");
    assert!(report.verified);
    assert_eq!(report.bytes_sent, 48);
    assert_eq!(report.sha256, sha);
    assert_eq!(report.source_sha256, sha, "the source never changed underneath it");
    assert_eq!(control.status().stage, TransferStage::Done);
}

#[tokio::test]
async fn a_pause_asked_for_by_the_peer_is_answered_with_the_boundary_only() {
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(48);
    let src = write_temp(dir.path(), "pause-there.bin", &payload);
    let control = TransferControl::new();
    let (mut client, mut server) = tls_pair().await;

    let r = request_controlled(81, &src, 8, &control);
    let send = tokio::spawn(async move { send_transfer(&mut client, &r, &mut silent).await });
    read_begin(&mut server).await;
    server
        .send_envelope(&accept_frame_epoch(81, 2, 1))
        .await
        .unwrap();
    next_chunk(&mut server).await;
    next_chunk(&mut server).await;

    server
        .send_envelope(&pause_frame(81, 1))
        .await
        .unwrap();
    let marker = next_env(&mut server).await;
    assert_eq!(
        marker.kind,
        MessageType::TransferPaused,
        "the side asked for stops and names its boundary; it does not echo the request"
    );
    assert_eq!(marker.payload["offset"], 16);

    server
        .send_envelope(&pause_ok_frame(81, 1, 16))
        .await
        .unwrap();
    wait_until_stage(&control, TransferStage::Paused).await;
    control.cancel();
    let err = send.await.unwrap().expect_err("a cancel ends it");
    assert!(err.to_string().contains("cancelled"), "{err}");
    assert_eq!(control.status().stage, TransferStage::Cancelled);
}

#[tokio::test]
async fn a_pause_taken_before_the_first_byte_boundaries_at_zero() {
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(48);
    let sha = sha256_hex(&payload);
    let src = write_temp(dir.path(), "pause-zero.bin", &payload);
    let control = TransferControl::new();
    // The wish is set first: the transfer is born paused, and its boundary is zero.
    control.pause();
    let (mut client, mut server) = tls_pair().await;

    let r = request_controlled(82, &src, 8, &control);
    let send = tokio::spawn(async move { send_transfer(&mut client, &r, &mut silent).await });
    read_begin(&mut server).await;
    server
        .send_envelope(&accept_frame_epoch(82, 2, 1))
        .await
        .unwrap();
    control.pause();
    // The wish was already set when the accept arrived, so the very first thing this
    // side says is the request, and its boundary is nothing at all.
    let request = next_env(&mut server).await;
    assert_eq!(request.kind, MessageType::TransferPause);
    let marker = next_env(&mut server).await;
    assert_eq!(marker.kind, MessageType::TransferPaused);
    assert_eq!(marker.payload["offset"], 0, "nothing was framed, so nothing is claimed");
    server.send_envelope(&pause_ok_frame(82, 1, 0)).await.unwrap();
    wait_until_stage(&control, TransferStage::Paused).await;
    assert_eq!(control.status().offset, 0);

    control.resume();
    assert_eq!(next_env(&mut server).await.kind, MessageType::TransferResume);
    // A resume at zero must produce exactly the same file as no pause at all.
    server
        .send_envelope(&resume_accept_frame(82, 0, 2, 2))
        .await
        .unwrap();
    for seq in 0..2 {
        assert_eq!(next_chunk(&mut server).await.seq, seq);
    }
    server.send_envelope(&credit_frame_numbered(82, 2, 2, 1)).await.unwrap();
    for seq in 2..4 {
        assert_eq!(next_chunk(&mut server).await.seq, seq);
    }
    server.send_envelope(&credit_frame_numbered(82, 2, 2, 2)).await.unwrap();
    for seq in 4..6 {
        assert_eq!(next_chunk(&mut server).await.seq, seq);
    }
    assert_eq!(next_env(&mut server).await.kind, MessageType::TransferComplete);
    server.send_envelope(&result_frame(82, true, &sha, 48)).await.unwrap();
    let report = send.await.unwrap().unwrap();
    assert!(report.verified);
    assert_eq!(report.sha256, sha);
}

#[tokio::test]
async fn a_second_pause_request_buys_the_same_boundary_and_nothing_else() {
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(48);
    let src = write_temp(dir.path(), "pause-twice.bin", &payload);
    let control = TransferControl::new();
    let (mut client, mut server) = tls_pair().await;

    let r = request_controlled(83, &src, 8, &control);
    let send = tokio::spawn(async move { send_transfer(&mut client, &r, &mut silent).await });
    read_begin(&mut server).await;
    server.send_envelope(&accept_frame_epoch(83, 2, 1)).await.unwrap();
    next_chunk(&mut server).await;
    next_chunk(&mut server).await;
    control.pause();
    assert_eq!(next_env(&mut server).await.kind, MessageType::TransferPause);
    let first = next_env(&mut server).await;
    assert_eq!(first.kind, MessageType::TransferPaused);

    // The same request twice, from a peer that is not sure it was heard.
    server.send_envelope(&pause_frame(83, 1)).await.unwrap();
    server.send_envelope(&pause_frame(83, 1)).await.unwrap();
    let again = next_env(&mut server).await;
    assert_eq!(again.kind, MessageType::TransferPaused);
    assert_eq!(again.payload["offset"], first.payload["offset"]);
    assert_eq!(again.payload["generation"], 1);

    server.send_envelope(&pause_ok_frame(83, 1, 16)).await.unwrap();
    wait_until_stage(&control, TransferStage::Paused).await;
    control.cancel();
    assert!(send.await.unwrap().is_err());
}

#[tokio::test]
async fn a_pause_for_an_epoch_this_transfer_left_behind_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(48);
    let src = write_temp(dir.path(), "pause-stale.bin", &payload);
    let (mut client, mut server) = tls_pair().await;

    let r = request(84, &src, 8);
    let send = tokio::spawn(async move { send_transfer(&mut client, &r, &mut silent).await });
    read_begin(&mut server).await;
    server.send_envelope(&accept_frame_epoch(84, 8, 1)).await.unwrap();
    // A pause naming an epoch this side has never been in cannot stop the transfer.
    server.send_envelope(&pause_frame(84, 9)).await.unwrap();
    server.send_envelope(&pause_frame(84, 0)).await.unwrap();
    let mut sequences = Vec::new();
    for _ in 0..6 {
        sequences.push(next_chunk_lenient(&mut server).await.seq);
    }
    assert_eq!(sequences, vec![0, 1, 2, 3, 4, 5]);
    assert_eq!(next_interesting(&mut server).await.kind, MessageType::TransferComplete);
    server
        .send_envelope(&result_frame(84, true, &sha256_hex(&payload), 48))
        .await
        .unwrap();
    assert!(send.await.unwrap().unwrap().verified);
}

#[tokio::test]
async fn heartbeats_are_answered_while_a_transfer_is_paused() {
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(48);
    let src = write_temp(dir.path(), "pause-beat.bin", &payload);
    let control = TransferControl::new();
    let (mut client, mut server) = tls_pair().await;

    let r = request_controlled(85, &src, 8, &control);
    let send = tokio::spawn(async move { send_transfer(&mut client, &r, &mut silent).await });
    read_begin(&mut server).await;
    server.send_envelope(&accept_frame_epoch(85, 2, 1)).await.unwrap();
    next_chunk(&mut server).await;
    next_chunk(&mut server).await;
    control.pause();
    assert_eq!(next_env(&mut server).await.kind, MessageType::TransferPause);
    assert_eq!(next_env(&mut server).await.kind, MessageType::TransferPaused);
    server.send_envelope(&pause_ok_frame(85, 1, 16)).await.unwrap();
    wait_until_stage(&control, TransferStage::Paused).await;

    // The session the transfer rides on is still a session.
    let ping = Envelope::new(MessageType::Ping, "beat-1", 0, serde_json::json!({}));
    server.send_envelope(&ping).await.unwrap();
    let pong = next_env(&mut server).await;
    assert_eq!(pong.kind, MessageType::Pong, "a paused transfer keeps the heartbeat");
    assert_eq!(pong.id, "beat-1");

    control.cancel();
    assert!(send.await.unwrap().is_err());
}

#[tokio::test]
async fn a_peer_that_opens_no_epoch_is_never_offered_a_pause() {
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(48);
    let sha = sha256_hex(&payload);
    let src = write_temp(dir.path(), "pause-legacy.bin", &payload);
    let control = TransferControl::new();
    let (mut client, mut server) = tls_pair().await;

    let r = request_controlled(86, &src, 8, &control);
    let send = tokio::spawn(async move { send_transfer(&mut client, &r, &mut silent).await });
    read_begin(&mut server).await;
    // An M3 acceptance: a window, but no epoch.
    server.send_envelope(&accept_frame_window(86, true, None, 2)).await.unwrap();
    control.pause();

    // The wish cannot be honoured, so it must not be pretended: the bytes go, and
    // no pause frame ever leaves this side.
    for seq in 0..2 {
        assert_eq!(next_chunk(&mut server).await.seq, seq);
    }
    server.send_envelope(&credit_frame(86, 2)).await.unwrap();
    for seq in 2..4 {
        assert_eq!(next_chunk(&mut server).await.seq, seq);
    }
    server.send_envelope(&credit_frame(86, 2)).await.unwrap();
    for seq in 4..6 {
        assert_eq!(next_chunk(&mut server).await.seq, seq);
    }
    assert_eq!(next_env(&mut server).await.kind, MessageType::TransferComplete);
    server.send_envelope(&result_frame(86, true, &sha, 48)).await.unwrap();
    let report = send.await.unwrap().expect("a legacy peer must still complete");
    assert!(report.verified);
    assert!(
        !control.status().peer_controls,
        "and the screen learns that this transfer cannot be paused"
    );
    assert_eq!(control.status().stage, TransferStage::Done);
}

#[tokio::test]
async fn a_confirmed_boundary_that_disagrees_with_the_bytes_sent_fails_loudly() {
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(48);
    let src = write_temp(dir.path(), "pause-lie.bin", &payload);
    let control = TransferControl::new();
    let (mut client, mut server) = tls_pair().await;

    let r = request_controlled(87, &src, 8, &control);
    let send = tokio::spawn(async move { send_transfer(&mut client, &r, &mut silent).await });
    read_begin(&mut server).await;
    server.send_envelope(&accept_frame_epoch(87, 2, 1)).await.unwrap();
    next_chunk(&mut server).await;
    next_chunk(&mut server).await;
    control.pause();
    assert_eq!(next_env(&mut server).await.kind, MessageType::TransferPause);
    let marker = next_env(&mut server).await;
    assert_eq!(marker.payload["offset"], 16);
    // The peer confirms eight bytes for a boundary of sixteen: a chunk went missing,
    // which is the one thing a pause must never paper over.
    server.send_envelope(&pause_ok_frame(87, 1, 8)).await.unwrap();

    let err = send.await.unwrap().expect_err("a lost byte cannot be resumed");
    assert!(
        matches!(err, NetError::Integrity),
        "expected an integrity failure, got {err:?}"
    );
    assert_eq!(control.status().stage, TransferStage::Failed);
}

#[tokio::test]
async fn an_old_credit_grant_opens_no_window_after_a_resume() {
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(48);
    let src = write_temp(dir.path(), "credit-stale.bin", &payload);
    let control = TransferControl::new();
    let (mut client, mut server) = tls_pair().await;

    let r = request_controlled(88, &src, 8, &control);
    let send = tokio::spawn(async move { send_transfer(&mut client, &r, &mut silent).await });
    read_begin(&mut server).await;
    server.send_envelope(&accept_frame_epoch(88, 2, 1)).await.unwrap();
    next_chunk(&mut server).await;
    next_chunk(&mut server).await;
    control.pause();
    assert_eq!(next_env(&mut server).await.kind, MessageType::TransferPause);
    assert_eq!(next_env(&mut server).await.kind, MessageType::TransferPaused);
    server.send_envelope(&pause_ok_frame(88, 1, 16)).await.unwrap();
    wait_until_stage(&control, TransferStage::Paused).await;

    control.resume();
    assert_eq!(next_env(&mut server).await.kind, MessageType::TransferResume);
    server.send_envelope(&resume_accept_frame(88, 16, 2, 2)).await.unwrap();
    next_chunk(&mut server).await;
    next_chunk(&mut server).await;

    // Room owed under the epoch that just closed cannot authorize this one.
    server
        .send_envelope(&credit_frame_numbered(88, 2, 1, 9))
        .await
        .unwrap();
    assert_quiet(&mut server, Duration::from_millis(300)).await;
    // The same grant under the live epoch does.
    server
        .send_envelope(&credit_frame_numbered(88, 2, 2, 1))
        .await
        .unwrap();
    next_chunk(&mut server).await;
    next_chunk(&mut server).await;

    control.cancel();
    assert!(send.await.unwrap().is_err());
}

#[tokio::test]
async fn a_repeated_credit_grant_buys_no_extra_room() {
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(48);
    let src = write_temp(dir.path(), "credit-dup.bin", &payload);
    let (mut client, mut server) = tls_pair().await;

    let r = request(89, &src, 8);
    let send = tokio::spawn(async move { send_transfer(&mut client, &r, &mut silent).await });
    read_begin(&mut server).await;
    server.send_envelope(&accept_frame_epoch(89, 2, 1)).await.unwrap();
    next_chunk(&mut server).await;
    next_chunk(&mut server).await;

    let grant = credit_frame_numbered(89, 2, 1, 1);
    server.send_envelope(&grant).await.unwrap();
    next_chunk(&mut server).await;
    next_chunk(&mut server).await;
    // The same frame again: a window of two cannot become a window of four.
    server.send_envelope(&grant).await.unwrap();
    assert_quiet(&mut server, Duration::from_millis(300)).await;

    server.send_envelope(&credit_frame_numbered(89, 2, 1, 2)).await.unwrap();
    next_chunk(&mut server).await;
    next_chunk(&mut server).await;
    assert_eq!(next_interesting(&mut server).await.kind, MessageType::TransferComplete);
    server
        .send_envelope(&result_frame(89, true, &sha256_hex(&payload), 48))
        .await
        .unwrap();
    assert!(send.await.unwrap().unwrap().verified);
}

#[tokio::test]
async fn the_receiving_end_can_open_the_resume_itself() {
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(48);
    let src = write_temp(dir.path(), "resume-peer.bin", &payload);
    let control = TransferControl::new();
    let (mut client, mut server) = tls_pair().await;

    let r = request_controlled(90, &src, 8, &control);
    let send = tokio::spawn(async move { send_transfer(&mut client, &r, &mut silent).await });
    read_begin(&mut server).await;
    server.send_envelope(&accept_frame_epoch(90, 2, 1)).await.unwrap();
    next_chunk(&mut server).await;
    next_chunk(&mut server).await;
    // The pause is asked for by the peer, so this side has no wish of its own left
    // standing that could pull the transfer back down after the resume.
    server.send_envelope(&pause_frame(90, 1)).await.unwrap();
    let marker = next_env(&mut server).await;
    assert_eq!(marker.kind, MessageType::TransferPaused);
    server.send_envelope(&pause_ok_frame(90, 1, 16)).await.unwrap();
    wait_until_stage(&control, TransferStage::Paused).await;

    // The receiver answers with a fresh epoch and its own offset, unasked: the
    // sender must take that number and go on, after proving its source again.
    server.send_envelope(&resume_accept_frame(90, 16, 2, 2)).await.unwrap();
    let seq = next_chunk(&mut server).await.seq;
    assert_eq!(seq, 2, "the resume offset decides the sequence, as always");
    next_chunk(&mut server).await;
    control.cancel();
    assert!(send.await.unwrap().is_err());
}

#[tokio::test]
async fn an_acceptance_for_the_epoch_already_in_force_resumes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(48);
    let src = write_temp(dir.path(), "resume-stale.bin", &payload);
    let control = TransferControl::new();
    let (mut client, mut server) = tls_pair().await;

    let r = request_controlled(91, &src, 8, &control);
    let send = tokio::spawn(async move { send_transfer(&mut client, &r, &mut silent).await });
    read_begin(&mut server).await;
    server.send_envelope(&accept_frame_epoch(91, 2, 1)).await.unwrap();
    next_chunk(&mut server).await;
    next_chunk(&mut server).await;
    control.pause();
    assert_eq!(next_env(&mut server).await.kind, MessageType::TransferPause);
    assert_eq!(next_env(&mut server).await.kind, MessageType::TransferPaused);
    server.send_envelope(&pause_ok_frame(91, 1, 16)).await.unwrap();
    wait_until_stage(&control, TransferStage::Paused).await;

    // A copy of the acceptance that opened this epoch cannot resume it: it names no
    // newer epoch, so it authorizes nothing.
    server.send_envelope(&accept_frame_epoch(91, 2, 1)).await.unwrap();
    server.send_envelope(&accept_frame_epoch(91, 2, 0)).await.unwrap();
    assert_quiet(&mut server, Duration::from_millis(300)).await;
    assert_eq!(control.status().stage, TransferStage::Paused);

    control.cancel();
    assert!(send.await.unwrap().is_err());
}

#[tokio::test]
async fn a_resume_of_a_changed_source_is_cancelled_not_sent() {
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(48);
    let src = write_temp(dir.path(), "changed.bin", &payload);
    let control = TransferControl::new();
    let (mut client, mut server) = tls_pair().await;

    let r = request_controlled(92, &src, 8, &control);
    let send = tokio::spawn(async move { send_transfer(&mut client, &r, &mut silent).await });
    read_begin(&mut server).await;
    server.send_envelope(&accept_frame_epoch(92, 2, 1)).await.unwrap();
    next_chunk(&mut server).await;
    next_chunk(&mut server).await;
    control.pause();
    assert_eq!(next_env(&mut server).await.kind, MessageType::TransferPause);
    assert_eq!(next_env(&mut server).await.kind, MessageType::TransferPaused);
    server.send_envelope(&pause_ok_frame(92, 1, 16)).await.unwrap();
    wait_until_stage(&control, TransferStage::Paused).await;

    // Someone edits the file while the transfer is parked.
    let mut different = payload.clone();
    different[40] ^= 0xff;
    std::fs::write(&src, &different).unwrap();

    control.resume();
    assert_eq!(next_env(&mut server).await.kind, MessageType::TransferResume);
    server
        .send_envelope(&resume_accept_frame(92, 16, 2, 2))
        .await
        .unwrap();
    let verdict = next_interesting(&mut server).await;
    assert_eq!(
        verdict.kind,
        MessageType::TransferCancel,
        "a changed source is refused on the session, not silently resent"
    );
    let reason = verdict.payload["reason"].as_str().unwrap_or_default();
    assert!(reason.contains("changed"), "the peer hears why: {reason}");

    let err = send.await.unwrap().expect_err("and this side stops");
    assert!(err.to_string().contains("changed"), "{err}");
    assert_eq!(control.status().stage, TransferStage::Cancelled);
}

#[tokio::test]
async fn a_resume_offset_past_the_end_of_the_file_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(48);
    let src = write_temp(dir.path(), "past-end.bin", &payload);
    let control = TransferControl::new();
    let (mut client, mut server) = tls_pair().await;

    let r = request_controlled(93, &src, 8, &control);
    let send = tokio::spawn(async move { send_transfer(&mut client, &r, &mut silent).await });
    read_begin(&mut server).await;
    server.send_envelope(&accept_frame_epoch(93, 2, 1)).await.unwrap();
    next_chunk(&mut server).await;
    next_chunk(&mut server).await;
    control.pause();
    assert_eq!(next_env(&mut server).await.kind, MessageType::TransferPause);
    assert_eq!(next_env(&mut server).await.kind, MessageType::TransferPaused);
    server.send_envelope(&pause_ok_frame(93, 1, 16)).await.unwrap();
    wait_until_stage(&control, TransferStage::Paused).await;

    control.resume();
    assert_eq!(next_env(&mut server).await.kind, MessageType::TransferResume);
    // A peer that claims more bytes than the file has cannot make this side seek
    // past its own end.
    server
        .send_envelope(&resume_accept_frame(93, 4_096, 2, 2))
        .await
        .unwrap();
    let err = send.await.unwrap().expect_err("an impossible offset is refused");
    assert!(
        matches!(err, NetError::Integrity),
        "expected an integrity refusal, got {err:?}"
    );
}

#[tokio::test]
async fn cancel_from_this_side_names_the_transfer_and_stops_the_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(48);
    let src = write_temp(dir.path(), "cancel-here.bin", &payload);
    let control = TransferControl::new();
    let (mut client, mut server) = tls_pair().await;

    let r = request_controlled(94, &src, 8, &control);
    let send = tokio::spawn(async move { send_transfer(&mut client, &r, &mut silent).await });
    read_begin(&mut server).await;
    server.send_envelope(&accept_frame_epoch(94, 2, 1)).await.unwrap();
    next_chunk(&mut server).await;
    next_chunk(&mut server).await;

    control.cancel();
    let frame = next_env(&mut server).await;
    assert_eq!(frame.kind, MessageType::TransferCancel);
    assert_eq!(frame.payload["stream_id"], 94);
    let err = send.await.unwrap().expect_err("a cancel is not a delivery");
    assert!(err.to_string().contains("cancelled"), "{err}");
    assert_eq!(control.status().stage, TransferStage::Cancelled);
    assert_eq!(
        control.status().offset, 16,
        "and the count it stopped at is the count it really sent"
    );
}

#[tokio::test]
async fn a_cancel_from_the_peer_ends_the_wait_for_an_answer() {
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(48);
    let src = write_temp(dir.path(), "cancel-there.bin", &payload);
    let control = TransferControl::new();
    let (mut client, mut server) = tls_pair().await;

    let r = request_controlled(95, &src, 8, &control);
    let send = tokio::spawn(async move { send_transfer(&mut client, &r, &mut silent).await });
    read_begin(&mut server).await;
    // Nothing accepted yet: the offer is standing, and the peer decides no.
    server.send_envelope(&cancel_frame(95)).await.unwrap();
    let err = send.await.unwrap().expect_err("the offer was withdrawn");
    assert!(err.to_string().contains("cancelled"), "{err}");
    assert_eq!(control.status().stage, TransferStage::Cancelled);
}

#[tokio::test]
async fn a_press_for_cancel_cannot_unpublish_a_file_the_verdict_verified() {
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(48);
    let sha = sha256_hex(&payload);
    let src = write_temp(dir.path(), "verdict-first.bin", &payload);
    let control = TransferControl::new();
    let (mut client, mut server) = tls_pair().await;

    let r = request_controlled(96, &src, 8, &control);
    let send = tokio::spawn(async move { send_transfer(&mut client, &r, &mut silent).await });
    read_begin(&mut server).await;
    server.send_envelope(&accept_frame_epoch(96, 8, 1)).await.unwrap();
    for _ in 0..6 {
        next_chunk(&mut server).await;
    }
    assert_eq!(next_interesting(&mut server).await.kind, MessageType::TransferComplete);
    // Every byte is away and the summary is sent. A press now is a wish about a
    // transfer this side can no longer take back.
    control.cancel();
    server.send_envelope(&result_frame(96, true, &sha, 48)).await.unwrap();

    let report = send.await.unwrap().expect("the verdict decides, not the press");
    assert!(report.verified);
    assert_eq!(control.status().stage, TransferStage::Done);
}

#[tokio::test]
async fn a_cancelled_transfer_leaves_the_session_carrying_the_next_one() {
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(48);
    let sha = sha256_hex(&payload);
    let src = write_temp(dir.path(), "after-cancel.bin", &payload);
    let (mut client, mut server) = tls_pair().await;

    // One transfer, cancelled by this side.
    let control = TransferControl::new();
    let first = request_controlled(97, &src, 8, &control);
    let mut sink = silent;
    let (cancelled, _) = tokio::join!(
        send_transfer(&mut client, &first, &mut sink),
        async {
            read_begin(&mut server).await;
            let yes = accept_frame_epoch(97, 2, 1);
            server.send_envelope(&yes).await.unwrap();
            // Both chunks the window allows, or the next frame this side reads would
            // be a chunk wearing a cancel's clothes.
            next_chunk(&mut server).await;
            next_chunk(&mut server).await;
            control.cancel();
            assert_eq!(next_env(&mut server).await.kind, MessageType::TransferCancel);
        },
    );
    assert!(cancelled.is_err(), "a cancel is not a delivery");
    assert_eq!(control.status().stage, TransferStage::Cancelled);

    // The same session, the next transfer, uninterrupted.
    let second = request(98, &src, 8);
    let mut next_sink = silent;
    let (report, _) = tokio::join!(
        send_transfer(&mut client, &second, &mut next_sink),
        async {
            read_begin(&mut server).await;
            let yes = accept_frame_epoch(98, 8, 1);
            server.send_envelope(&yes).await.unwrap();
            let mut bytes = 0usize;
            for _ in 0..6 {
                bytes += next_chunk_lenient(&mut server).await.data.len();
            }
            assert_eq!(bytes, 48);
            server.send_envelope(&result_frame(98, true, &sha, 48)).await.unwrap();
        },
    );
    let report = report.expect("a cancel must not cost the session its next transfer");
    assert!(report.verified);
}

// ---------- the receiving half, driven by a scripted sender ----------

#[tokio::test]
async fn a_receiver_pause_drains_then_resumes_to_the_same_digest() {
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(64);
    let sha = sha256_hex(&payload);
    let chunk = 8usize;
    let dest = dir.path().join("rx-resume.bin");
    let control = TransferControl::new();
    let (mut client, mut server) = tls_pair().await;

    let begin = begin_payload(100, "rx-resume.bin", payload.len() as u64, chunk as u32, &sha, 0);
    let opts = ReceiveOptions {
        control: Some(control.clone()),
        parked: None,
        ..Default::default()
    };
    let dest_in = dest.clone();
    let receive = tokio::spawn(async move {
        receive_announced_file_with(&mut server, &begin, &dest_in, LONG, &mut |_| {}, &opts).await
    });

    let accept = next_interesting(&mut client).await;
    assert_eq!(accept.kind, MessageType::TransferAccept);
    assert_eq!(accept.payload["window_chunks"], 16);
    assert_eq!(accept.payload["generation"], 1, "the receiver opens the epoch");
    assert_eq!(accept.payload["resume_from"], 0);

    for seq in 0..4u64 {
        let at = (seq as usize) * chunk;
        client
            .send_chunk(&Chunk::new(
                100,
                seq,
                at as u64,
                payload[at..at + chunk].to_vec(),
                false,
            ))
            .await
            .unwrap();
    }
    control.pause();
    let request = next_interesting(&mut client).await;
    assert_eq!(request.kind, MessageType::TransferPause);
    assert_eq!(request.payload["generation"], 1);

    // The sender's boundary: everything it framed, which is exactly these 32 bytes.
    client
        .send_envelope(&paused_frame(100, 1, 32))
        .await
        .unwrap();
    let confirmed = next_interesting(&mut client).await;
    assert_eq!(confirmed.kind, MessageType::TransferPauseOk);
    assert_eq!(
        confirmed.payload["offset"], 32,
        "the confirmed number is what this device wrote, not what it was told"
    );
    wait_until_stage(&control, TransferStage::Paused).await;
    assert_eq!(control.status().offset, 32);
    let staged = control.status().part_path.clone().expect("a paused receiver knows its own staged file");
    assert_eq!(std::fs::metadata(&staged).unwrap().len(), 32);
    assert!(!dest.exists(), "a paused transfer publishes nothing");

    // Resume: the sender asks, and this side answers with its own proven offset.
    client.send_envelope(&resume_frame(100, 1)).await.unwrap();
    let resumed = next_interesting(&mut client).await;
    assert_eq!(resumed.kind, MessageType::TransferAccept);
    assert_eq!(resumed.payload["resume_from"], 32);
    assert_eq!(resumed.payload["generation"], 2, "a fresh epoch, a fresh window");
    assert_eq!(resumed.payload["window_chunks"], 16);

    for seq in 4..8u64 {
        let at = (seq as usize) * chunk;
        client
            .send_chunk(&Chunk::new(
                100,
                seq,
                at as u64,
                payload[at..at + chunk].to_vec(),
                seq == 7,
            ))
            .await
            .unwrap();
    }
    client
        .send_envelope(&complete_frame(100, &sha))
        .await
        .unwrap();
    let verdict = next_interesting(&mut client).await;
    assert_eq!(verdict.kind, MessageType::TransferResult);
    assert_eq!(verdict.payload["verified"], true);
    assert_eq!(verdict.payload["actual_sha256"], sha.clone());

    let received = receive.await.unwrap().expect("the resumed file must verify");
    assert_eq!(received.sha256, sha, "a resumed file hashes like an uninterrupted one");
    assert_eq!(std::fs::read(&dest).unwrap(), payload);
    assert_eq!(control.status().stage, TransferStage::Done);
    assert!(
        !staged.exists(),
        "the staged file became the destination, it did not stay beside it"
    );
}

#[tokio::test]
async fn a_chunk_after_a_confirmed_boundary_is_a_breach() {
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(64);
    let sha = sha256_hex(&payload);
    let chunk = 8usize;
    let dest = dir.path().join("rx-breach.bin");
    let control = TransferControl::new();
    let (mut client, mut server) = tls_pair().await;

    let begin = begin_payload(101, "rx-breach.bin", payload.len() as u64, chunk as u32, &sha, 0);
    let opts = ReceiveOptions {
        control: Some(control.clone()),
        parked: None,
        ..Default::default()
    };
    let dest_in = dest.clone();
    let receive = tokio::spawn(async move {
        receive_announced_file_with(&mut server, &begin, &dest_in, LONG, &mut |_| {}, &opts).await
    });
    next_interesting(&mut client).await;
    for seq in 0..2u64 {
        let at = (seq as usize) * chunk;
        client
            .send_chunk(&Chunk::new(101, seq, at as u64, payload[at..at + chunk].to_vec(), false))
            .await
            .unwrap();
    }
    control.pause();
    assert_eq!(next_interesting(&mut client).await.kind, MessageType::TransferPause);
    client.send_envelope(&paused_frame(101, 1, 16)).await.unwrap();
    assert_eq!(
        next_interesting(&mut client).await.kind,
        MessageType::TransferPauseOk
    );
    wait_until_stage(&control, TransferStage::Paused).await;

    // A byte after the agreed boundary was authorized by no window and no epoch.
    client
        .send_chunk(&Chunk::new(101, 2, 16, payload[16..24].to_vec(), false))
        .await
        .unwrap();
    let err = receive.await.unwrap().expect_err("a breach cannot be a delivery");
    assert!(
        matches!(err, NetError::Integrity),
        "expected an integrity failure, got {err:?}"
    );
    assert!(!dest.exists(), "and nothing is published from bytes this side refused");
    assert!(
        !dir.path().join("rx-breach.bin.part").exists(),
        "the staged file is removed, not kept"
    );
}

#[tokio::test]
async fn a_paused_receiver_is_not_a_timed_out_sender() {
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(64);
    let sha = sha256_hex(&payload);
    let chunk = 8usize;
    let dest = dir.path().join("rx-long.bin");
    let control = TransferControl::new();
    let (mut client, mut server) = tls_pair().await;

    let begin = begin_payload(102, "rx-long.bin", payload.len() as u64, chunk as u32, &sha, 0);
    let opts = ReceiveOptions {
        control: Some(control.clone()),
        parked: None,
        ..Default::default()
    };
    // The idle bound is deliberately tiny: it is what would kill a paused transfer
    // if a pause were mistaken for a sender that stopped answering.
    let idle = Duration::from_millis(200);
    let dest_in = dest.clone();
    let receive = tokio::spawn(async move {
        receive_announced_file_with(&mut server, &begin, &dest_in, idle, &mut |_| {}, &opts).await
    });
    next_interesting(&mut client).await;
    let at = 0usize;
    client
        .send_chunk(&Chunk::new(102, 0, at as u64, payload[at..at + chunk].to_vec(), false))
        .await
        .unwrap();
    control.pause();
    assert_eq!(next_interesting(&mut client).await.kind, MessageType::TransferPause);
    client.send_envelope(&paused_frame(102, 1, 8)).await.unwrap();
    assert_eq!(next_interesting(&mut client).await.kind, MessageType::TransferPauseOk);
    wait_until_stage(&control, TransferStage::Paused).await;

    // Longer than the idle bound by a wide margin, and nothing dies.
    tokio::time::sleep(Duration::from_millis(900)).await;
    assert_eq!(
        control.status().stage,
        TransferStage::Paused,
        "a long pause is a pause, not a failure and not a completion"
    );

    client.send_envelope(&resume_frame(102, 1)).await.unwrap();
    let resumed = next_interesting(&mut client).await;
    assert_eq!(resumed.payload["resume_from"], 8);
    for seq in 1..8u64 {
        let at = (seq as usize) * chunk;
        client
            .send_chunk(&Chunk::new(
                102,
                seq,
                at as u64,
                payload[at..at + chunk].to_vec(),
                seq == 7,
            ))
            .await
            .unwrap();
    }
    client
        .send_envelope(&complete_frame(102, &sha))
        .await
        .unwrap();
    let received = receive.await.unwrap().expect("the transfer survived its pause");
    assert_eq!(received.sha256, sha);
    assert_eq!(std::fs::read(&dest).unwrap(), payload);
}

#[tokio::test]
async fn a_cancel_while_paused_removes_the_staged_file_and_keeps_the_session() {
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(64);
    let chunk = 8usize;
    let dest = dir.path().join("rx-cancel.bin");
    let control = TransferControl::new();
    let (mut client, mut server) = tls_pair().await;

    let begin = begin_payload(
        103,
        "rx-cancel.bin",
        payload.len() as u64,
        chunk as u32,
        &sha256_hex(&payload),
        0,
    );
    let opts = ReceiveOptions {
        control: Some(control.clone()),
        parked: None,
        ..Default::default()
    };
    let dest_in = dest.clone();
    let receive = tokio::spawn(async move {
        receive_announced_file_with(&mut server, &begin, &dest_in, LONG, &mut |_| {}, &opts).await
    });
    next_interesting(&mut client).await;
    client
        .send_chunk(&Chunk::new(103, 0, 0, payload[..chunk].to_vec(), false))
        .await
        .unwrap();
    control.pause();
    assert_eq!(next_interesting(&mut client).await.kind, MessageType::TransferPause);
    client.send_envelope(&paused_frame(103, 1, 8)).await.unwrap();
    assert_eq!(next_interesting(&mut client).await.kind, MessageType::TransferPauseOk);
    wait_until_stage(&control, TransferStage::Paused).await;

    control.cancel();
    let frame = next_interesting(&mut client).await;
    assert_eq!(
        frame.kind,
        MessageType::TransferCancel,
        "a pause that ends in a cancel is a cancel the peer is told about"
    );
    let err = receive.await.unwrap().expect_err("cancelled is not delivered");
    assert!(err.to_string().contains("cancelled"), "{err}");
    assert_eq!(control.status().stage, TransferStage::Cancelled);
    assert_left_nothing(dir.path(), "rx-cancel");
}

#[tokio::test]
async fn a_session_that_dies_while_paused_interrupts_and_keeps_what_it_can_prove() {
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(64);
    let sha = sha256_hex(&payload);
    let chunk = 8usize;
    let dest = dir.path().join("rx-interrupt.bin");
    let control = TransferControl::new();

    let staged = {
        let (mut client, mut server) = tls_pair().await;
        let begin = begin_payload(
            104,
            "rx-interrupt.bin",
            payload.len() as u64,
            chunk as u32,
            &sha,
            0,
        );
        let opts = ReceiveOptions {
            control: Some(control.clone()),
            parked: None,
            ..Default::default()
        };
        let dest_in = dest.clone();
        let receive = tokio::spawn(async move {
            receive_announced_file_with(&mut server, &begin, &dest_in, LONG, &mut |_| {}, &opts).await
        });
        next_interesting(&mut client).await;
        for seq in 0..4u64 {
            let at = (seq as usize) * chunk;
            client
                .send_chunk(&Chunk::new(
                    104,
                    seq,
                    at as u64,
                    payload[at..at + chunk].to_vec(),
                    false,
                ))
                .await
                .unwrap();
        }
        control.pause();
        assert_eq!(next_interesting(&mut client).await.kind, MessageType::TransferPause);
        client.send_envelope(&paused_frame(104, 1, 32)).await.unwrap();
        assert_eq!(next_interesting(&mut client).await.kind, MessageType::TransferPauseOk);
        wait_until_stage(&control, TransferStage::Paused).await;
        // The socket goes away under a paused transfer.
        drop(client);
        let err = receive.await.unwrap().expect_err("a dead session delivers nothing");
        assert!(session_gone(&err), "the interruption is a dead session, not a fault: {err:?}");
        let status = control.status();
        assert_eq!(status.stage, TransferStage::Interrupted);
        assert_ne!(
            status.stage,
            TransferStage::Paused,
            "a transfer whose session is gone is never reported as merely paused"
        );
        assert!(!dest.exists(), "and no partial file is published");
        let part = status.part_path.clone().expect("the staged bytes are kept for a deliberate resume");
        assert_eq!(std::fs::metadata(&part).unwrap().len(), 32);
        assert_eq!(
            status.prefix_sha256.as_deref(),
            Some(sha256_hex(&payload[..32]).as_str()),
            "with the proof this side recorded for them"
        );
        part
    };

    // A deliberate resume on a new session, in the same process run: the record from
    // the interrupted transfer is what makes it legal at all.
    let (mut client, mut server) = tls_pair().await;
    let parked = ParkedReceive {
        stream_id: 104,
        generation: 1,
        name: "rx-interrupt.bin".into(),
        size: payload.len() as u64,
        chunk_size: chunk as u32,
        file_sha256: sha.clone(),
        part_path: staged.clone(),
        written: 32,
        prefix_sha256: sha256_hex(&payload[..32]),
    };
    let claim = payload.len() as u64 + 4096;
    let begin = begin_payload(
        104,
        "rx-interrupt.bin",
        payload.len() as u64,
        chunk as u32,
        &sha,
        claim,
    );
    let opts = ReceiveOptions {
        control: None,
        parked: Some(parked),
        ..Default::default()
    };
    let dest_in = dest.clone();
    let receive = tokio::spawn(async move {
        receive_announced_file_with(&mut server, &begin, &dest_in, LONG, &mut |_| {}, &opts).await
    });
    let answer = next_interesting(&mut client).await;
    assert_eq!(answer.kind, MessageType::TransferAccept);
    assert_eq!(
        answer.payload["resume_from"], 32,
        "a sender's claim of {} is answered with this device's own proven number",
        claim
    );
    assert_eq!(answer.payload["generation"], 2);
    for seq in 4..8u64 {
        let at = (seq as usize) * chunk;
        client
            .send_chunk(&Chunk::new(
                104,
                seq,
                at as u64,
                payload[at..at + chunk].to_vec(),
                seq == 7,
            ))
            .await
            .unwrap();
    }
    client
        .send_envelope(&complete_frame(104, &sha))
        .await
        .unwrap();
    let received = receive.await.unwrap().expect("the parked file resumes");
    assert_eq!(received.sha256, sha);
    assert_eq!(std::fs::read(&dest).unwrap(), payload);
    assert!(!staged.exists());
}

#[tokio::test]
async fn a_pause_the_peer_never_confirms_fails_on_its_own_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(48);
    let src = write_temp(dir.path(), "pause-dead.bin", &payload);
    let control = TransferControl::new();
    let (mut client, mut server) = tls_pair().await;

    let mut r = request_controlled(105, &src, 8, &control);
    // The pause handshake is bounded like every other wait in a transfer, and the
    // test shortens only the bound, not the rule.
    r.result_timeout = SHORT;
    let send = tokio::spawn(async move { send_transfer(&mut client, &r, &mut silent).await });
    read_begin(&mut server).await;
    server.send_envelope(&accept_frame_epoch(105, 2, 1)).await.unwrap();
    next_chunk(&mut server).await;
    next_chunk(&mut server).await;
    control.pause();
    assert_eq!(next_env(&mut server).await.kind, MessageType::TransferPause);
    assert_eq!(next_env(&mut server).await.kind, MessageType::TransferPaused);
    // The peer says nothing at all about the boundary.
    let err = send.await.unwrap().expect_err("an unconfirmed pause is not a pause");
    assert!(matches!(err, NetError::Timeout), "{err:?}");
}

#[tokio::test]
async fn a_frame_from_a_dead_transfer_cannot_touch_the_next_one() {
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(48);
    let sha = sha256_hex(&payload);
    let src = write_temp(dir.path(), "late-frame.bin", &payload);
    let (mut client, mut server) = tls_pair().await;

    let r = request(106, &src, 8);
    let send = tokio::spawn(async move { send_transfer(&mut client, &r, &mut silent).await });
    read_begin(&mut server).await;
    server.send_envelope(&accept_frame_epoch(106, 8, 1)).await.unwrap();
    // Two frames from conversations that already ended, delivered mid-transfer.
    server.send_envelope(&cancel_frame(1111)).await.unwrap();
    server.send_envelope(&result_frame(2222, false, "nope", 0)).await.unwrap();
    server.send_envelope(&pause_frame(3333, 1)).await.unwrap();
    for seq in 0..6 {
        assert_eq!(
            next_chunk_lenient(&mut server).await.seq,
            seq,
            "a stranger's cancel must not stop this transfer"
        );
    }
    assert_eq!(
        next_interesting(&mut server).await.kind,
        MessageType::TransferComplete
    );
    server.send_envelope(&result_frame(106, true, &sha, 48)).await.unwrap();
    let report = send.await.unwrap().expect("and the verdict must still be believed");
    assert!(report.verified);
}


/// A stop is the one intent a later command cannot take back. Both engines write the
/// intent slot when they spend a pause they just confirmed, and a cancel that arrived a
/// moment earlier must survive that write: `cancelled` is an ending, not a state to
/// resume from.
#[test]
fn a_cancel_outlives_the_intent_written_after_it() {
    use udb_net::transfer::TransferIntent;

    let c = TransferControl::new();
    c.pause();
    assert_eq!(c.intent(), TransferIntent::Paused, "a pause is a wish");
    c.resume();
    assert_eq!(c.intent(), TransferIntent::Running, "and a resume answers it");

    c.cancel();
    c.resume();
    assert_eq!(
        c.intent(),
        TransferIntent::Cancelled,
        "the resume that spends a pause must not lift a stop"
    );
    c.wish(TransferIntent::Paused);
    assert_eq!(
        c.intent(),
        TransferIntent::Cancelled,
        "nor may a later pause ask overwrite it"
    );
    c.cancel();
    assert_eq!(c.intent(), TransferIntent::Cancelled, "and repeating a stop is free");
}

/// The application is told about a state change even when no byte caused it.
///
/// A receiver that parks has stopped writing, so a progress callback driven only by
/// writes leaves the screen saying "receiving" while its own transfer sits still. The
/// stage is the thing the controls are decided from, so the parked state has to arrive
/// with the same byte count as the write before it.
#[tokio::test]
async fn a_parked_receiver_reports_the_park_without_a_new_byte() {
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(64);
    let sha = sha256_hex(&payload);
    let chunk = 8usize;
    let dest = dir.path().join("rx-notify.bin");
    let control = TransferControl::new();
    let (mut client, mut server) = tls_pair().await;

    let begin = begin_payload(112, "rx-notify.bin", payload.len() as u64, chunk as u32, &sha, 0);
    let opts = ReceiveOptions {
        control: Some(control.clone()),
        parked: None,
        ..Default::default()
    };
    let seen: std::sync::Arc<std::sync::Mutex<Vec<(TransferStage, u64)>>> =
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_in = seen.clone();
    let ctl = control.clone();
    let dest_in = dest.clone();
    let receive = tokio::spawn(async move {
        receive_announced_file_with(
            &mut server,
            &begin,
            &dest_in,
            LONG,
            &mut move |done| {
                seen_in
                    .lock()
                    .unwrap()
                    .push((ctl.status().stage, done));
            },
            &opts,
        )
        .await
    });

    let accept = next_interesting(&mut client).await;
    assert_eq!(accept.kind, MessageType::TransferAccept);
    for seq in 0..2u64 {
        let at = (seq as usize) * chunk;
        client
            .send_chunk(&Chunk::new(
                112,
                seq,
                at as u64,
                payload[at..at + chunk].to_vec(),
                false,
            ))
            .await
            .unwrap();
    }
    // This side stops, and says where it stopped.
    client
        .send_envelope(&pause_frame(112, 1))
        .await
        .unwrap();
    client
        .send_envelope(&paused_frame(112, 1, 16))
        .await
        .unwrap();
    assert_eq!(next_interesting(&mut client).await.kind, MessageType::TransferPauseOk);
    wait_until_stage(&control, TransferStage::Paused).await;

    client
        .send_envelope(&resume_frame(112, 1))
        .await
        .unwrap();
    let resumed = next_interesting(&mut client).await;
    assert_eq!(resumed.kind, MessageType::TransferAccept);
    assert_eq!(resumed.payload["generation"], 2);
    assert_eq!(resumed.payload["resume_from"], 16);

    for seq in 2..8u64 {
        let at = (seq as usize) * chunk;
        client
            .send_chunk(&Chunk::new(
                112,
                seq,
                at as u64,
                payload[at..at + chunk].to_vec(),
                seq == 7,
            ))
            .await
            .unwrap();
    }
    client
        .send_envelope(&complete_frame(112, &sha))
        .await
        .unwrap();
    let verdict = next_interesting(&mut client).await;
    assert_eq!(verdict.payload["verified"], true);
    let received = receive.await.unwrap().expect("the resumed file must verify");
    assert_eq!(received.sha256, sha);
    assert_eq!(std::fs::read(&dest).unwrap(), payload);

    let recorded = seen.lock().unwrap();
    let parked = recorded
        .iter()
        .position(|(stage, _)| *stage == TransferStage::Paused)
        .expect("the application must be told the transfer parked");
    assert!(
        parked > 0 && recorded[parked].1 == recorded[parked - 1].1,
        "the park is reported with the byte count it already had, not a new one: {recorded:?}"
    );
    assert!(
        recorded
            .iter()
            .any(|(stage, _)| *stage == TransferStage::Pausing),
        "and the wait for the boundary is visible too: {recorded:?}"
    );
}

// ---------------------------------------------------------------------------
// M5 durable checkpoints: what the receiving loop promises, and when.
//
// Two clocks run inside the receive loop, and keeping them apart is the point.
// Flow control answers the wire: credit is paid as chunks are consumed, on M3's
// rhythm, because a sender that runs out of window stops moving. Durability
// answers the disk: an offset is promised to SQLite only after those same bytes
// have been synced. The M3 window is 1 MiB and the checkpoint interval is 4 MiB,
// so a loop that let credit wait for a checkpoint would deadlock a sender that
// was never asked to wait for anything.
// ---------------------------------------------------------------------------

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use udb_core::store::{Checkpoint, Store};
use udb_net::transfer::{
    CREDIT_GRANT_CHUNKS, CHECKPOINT_BYTES, CheckpointProposal, CompletionProof, DurableCheckpoints,
    DurabilityEvent, TransferIo,
};
use udb_net::{reconcile_staged, Received, StagedTransfer, StagedVerdict};

/// The peer these checkpoints are recorded under. The value is arbitrary; the column
/// is not, and a row without it could not be re-claimed by the device that owns it.
const PEER: &str = "peer-under-test";

/// A lock a poisoned mutex must not turn into a lost assertion: the crash-injection
/// tests below kill a task, and the data behind these locks is still sound.
fn guard<T>(m: &StdMutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// How many bytes the staged file really holds, once nobody is writing it.
///
/// Read through a handle, not through the directory entry - and only after the writer
/// is gone. While the receiving loop has the file open, a second handle on Windows can
/// report a length that is shorter than what the writer has already synced, so a test
/// that measured durability by polling the path would be measuring the wrong thing.
/// The engine's own promise is proven instead by the order of its events and, after a
/// crash, by `reconcile_staged` hashing the bytes that are really there.
fn disk_len(path: &Path) -> u64 {
    std::fs::File::open(path)
        .and_then(|f| f.metadata())
        .map(|m| m.len())
        .unwrap_or(0)
}

/// A checkpoint proposal is a promise, so its own shape has to hold up: a non-zero
/// offset, a digest that can be compared, and the epoch that makes it stale-able.
fn assert_well_formed(p: &CheckpointProposal) {
    assert!(p.offset > 0, "an offset of zero is not a promise worth writing down");
    assert_eq!(
        p.prefix_sha256.len(),
        64,
        "a prefix digest has to be a SHA-256: {:?}",
        p.prefix_sha256
    );
    assert!(
        p.prefix_sha256.chars().all(|c| c.is_ascii_hexdigit()),
        "and hex: {}",
        p.prefix_sha256
    );
    assert!(p.generation > 0, "the epoch it arrived in is what a resume checks: {p:?}");
}

/// One point of a checkpoint, named the way the crash matrix names it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum EventPoint {
    BeforeSync,
    Synced,
    Committed,
}

fn point_of(ev: &DurabilityEvent) -> EventPoint {
    match ev {
        DurabilityEvent::BeforeSync { .. } => EventPoint::BeforeSync,
        DurabilityEvent::Synced { .. } => EventPoint::Synced,
        DurabilityEvent::Committed { .. } => EventPoint::Committed,
    }
}

fn offset_of(ev: &DurabilityEvent) -> u64 {
    match ev {
        DurabilityEvent::BeforeSync { offset } | DurabilityEvent::Synced { offset } => *offset,
        DurabilityEvent::Committed { offset, .. } => *offset,
    }
}

/// What the seam does besides committing: the ordered log every test asserts on, plus
/// the one injected death or refusal the crash matrix needs.
#[derive(Clone, Copy)]
enum Injected {
    /// Nothing injected: durability on, the transfer runs to the end.
    Clean,
    /// The receive task dies at the `n`th (1-based) sighting of this point. A panic
    /// inside the task is the closest honest stand-in for a process killed there:
    /// everything already written stays on disk, nothing after it ever happens.
    /// What it cannot imitate is a power failure, which is said where it matters.
    PanicAt(EventPoint, u64),
    /// The `n`th commit refuses. That is a database which cannot make a promise, and
    /// the loop has to stop rather than keep accepting bytes it cannot account for.
    RefuseAt(u64),
}

/// The seam under construction: real SQLite rows behind the commit, an ordered event
/// log in front of it, and the crash or refusal the test asks for.
struct Checkpoints {
    /// Taken by the `ReceiveOptions` this is attached to.
    cps: Option<DurableCheckpoints>,
    events: Arc<StdMutex<Vec<DurabilityEvent>>>,
    store: Arc<StdMutex<Store>>,
}

impl Checkpoints {
    fn log(&self) -> Vec<DurabilityEvent> {
        guard(&self.events).clone()
    }

    /// The rows a restart would read back, newest first, exactly as `Store` returns
    /// them to the reconciliation walk.
    fn stored(&self, stream: u64) -> Vec<Checkpoint> {
        guard(&self.store).checkpoints(stream, PEER).unwrap()
    }
}

/// A durability seam backed by a real database file, because the promise being tested
/// is a durable one. The transaction that also advances `transfers.durable_offset` is
/// the store's own and is covered by the migration tests in `udb-core`; here the
/// question is only whether the receive loop ever asks for a promise it cannot keep.
fn seam(dir: &Path, stream: u64, part: &Path, interval: u64, injected: Injected) -> Checkpoints {
    let store = Arc::new(StdMutex::new(
        Store::open(dir.join("udb-m5-checkpoints.sqlite")).unwrap(),
    ));
    let events: Arc<StdMutex<Vec<DurabilityEvent>>> = Arc::new(StdMutex::new(Vec::new()));
    let sightings = Arc::new(AtomicU64::new(0));
    let commits = Arc::new(AtomicU64::new(0));

    let log = events.clone();
    let crash_point = injected;
    let observe = Arc::new(move |ev: &DurabilityEvent| {
        guard(&log).push(ev.clone());
        if let Injected::PanicAt(point, n) = crash_point {
            if point_of(ev) == point && sightings.fetch_add(1, Ordering::SeqCst) + 1 == n {
                panic!("injected crash at {point:?} #{n}");
            }
        }
    }) as Arc<dyn Fn(&DurabilityEvent) + Send + Sync>;

    let commit_store = store.clone();
    let commit_inject = injected;
    let probe_part = part.to_path_buf();
    let commit = Arc::new(move |p: &CheckpointProposal| -> udb_net::Result<()> {
        assert_well_formed(p);
        // Ask the file, not the file's length. Whatever this side is about to promise,
        // the bytes have to be readable out of the staged file right now - and that is
        // checked by reading them and hashing them, so the promise is verified against
        // the storage rather than against a counter this process kept for itself.
        let mut probe = std::fs::File::open(&probe_part)
            .unwrap_or_else(|e| panic!("the staged file is not readable at {}: {e}", p.offset));
        let mut held = vec![0u8; p.offset as usize];
        std::io::Read::read_exact(&mut probe, &mut held)
            .unwrap_or_else(|e| panic!("{} bytes were promised, reading them failed: {e}", p.offset));
        assert_eq!(
            sha256_hex(&held),
            p.prefix_sha256,
            "the checkpoint at {} does not match the bytes on disk",
            p.offset
        );
        let n = commits.fetch_add(1, Ordering::SeqCst) + 1;
        if let Injected::RefuseAt(m) = commit_inject {
            if n == m {
                return Err(NetError::State("injected: the checkpoint database refused".into()));
            }
        }
        guard(&commit_store)
            .record_checkpoint(stream, PEER, p.offset, &p.prefix_sha256, p.generation as i64, n as i64)
            .map_err(|e| NetError::State(e.to_string()))
    }) as Arc<dyn Fn(&CheckpointProposal) -> udb_net::Result<()> + Send + Sync>;

    Checkpoints {
        cps: Some(DurableCheckpoints {
            commit,
            interval,
            observe: Some(observe),
            publishing: None,
        }),
        events,
        store,
    }
}

/// The scripted sender the checkpoint tests share: frame the whole payload, then
/// announce it finished. The receiver is the only engine under test here.
async fn blast(client: &mut Client, stream: u64, payload: &[u8], chunk: usize) {
    for (seq, piece) in payload.chunks(chunk).enumerate() {
        let last = (seq + 1) * chunk >= payload.len();
        client
            .send_chunk(&Chunk::new(
                stream,
                seq as u64,
                (seq * chunk) as u64,
                piece.to_vec(),
                last,
            ))
            .await
            .unwrap();
    }
    client
        .send_envelope(&complete_frame(stream, &sha256_hex(payload)))
        .await
        .unwrap();
}

/// Start the real receiving loop with these options. The handle is handed back
/// because a crash-injection test has to observe the task dying, not its result.
#[allow(clippy::type_complexity)]
fn spawn_receiving(
    mut server: Server,
    begin: TransferBeginPayload,
    dest: PathBuf,
    opts: ReceiveOptions,
) -> tokio::task::JoinHandle<udb_net::Result<Received>> {
    tokio::spawn(async move {
        receive_announced_file_with(&mut server, &begin, &dest, LONG, &mut |_| {}, &opts).await
    })
}

/// Count the credit frames one io sends, so M3's rhythm can be read off a receive
/// loop that is also doing durability.
struct Counted<S> {
    inner: S,
    grants: Arc<StdMutex<Vec<u64>>>,
}

impl<S: TransferIo + Send> TransferIo for Counted<S> {
    async fn send_env(&mut self, env: &Envelope) -> udb_net::Result<()> {
        if env.kind == MessageType::TransferCredit {
            let p = serde_json::from_value::<TransferCreditPayload>(env.payload.clone()).unwrap();
            guard(&self.grants).push(p.chunks);
        }
        self.inner.send_env(env).await
    }

    async fn send_chunk(&mut self, chunk: &Chunk) -> udb_net::Result<()> {
        self.inner.send_chunk(chunk).await
    }

    async fn recv_inbound(&mut self) -> udb_net::Result<Inbound> {
        self.inner.recv_inbound().await
    }
}

/// The three statements one checkpoint is made of, in the only order that means
/// anything: the bytes are on the file, then they are synced, then they are promised.
fn triplet(offset: u64, payload: &[u8], generation: u64) -> [DurabilityEvent; 3] {
    [
        DurabilityEvent::BeforeSync { offset },
        DurabilityEvent::Synced { offset },
        DurabilityEvent::Committed {
            offset,
            prefix_sha256: sha256_hex(&payload[..offset as usize]),
            generation,
        },
    ]
}

#[tokio::test]
async fn every_durable_checkpoint_is_synced_before_it_is_committed() {
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(64);
    let sha = sha256_hex(&payload);
    let dest = dir.path().join("ordering.bin");
    let part = dir.path().join("ordering.bin.part");
    let (mut client, server) = tls_pair().await;

    // Two chunks apart, so one transfer produces four checkpoints and the order of
    // their statements is visible four times over rather than once.
    let mut ck = seam(dir.path(), 120, &part, 16, Injected::Clean);
    let opts = ReceiveOptions {
        control: None,
        parked: None,
        checkpoints: ck.cps.take(),
    };
    let begin = begin_payload(120, "ordering.bin", payload.len() as u64, 8, &sha, 0);
    let receive = spawn_receiving(server, begin, dest.clone(), opts);

    read_accept(&mut client).await;
    blast(&mut client, 120, &payload, 8).await;
    let received = receive.await.unwrap().expect("durability must not break a delivery");
    assert_eq!(received.sha256, sha);

    let mut expected = Vec::new();
    for offset in [16u64, 32, 48, 64] {
        expected.extend(triplet(offset, &payload, 1));
    }
    assert_eq!(
        ck.log(),
        expected,
        "Synced has to precede every Committed, at the same offset, with the digest of \
         exactly those bytes"
    );

    // And each promise is then checked against the delivered file rather than against a
    // length this side was still holding the handle for: a checkpoint whose digest the
    // bytes do not reproduce is a number recovery would have to refuse anyway.
    let delivered = std::fs::read(&dest).expect("the file publishes as it did before M5");
    assert_eq!(delivered, payload);
    for event in ck.log() {
        if let DurabilityEvent::Committed {
            offset,
            prefix_sha256,
            ..
        } = event
        {
            assert_eq!(
                prefix_sha256,
                sha256_hex(&delivered[..offset as usize]),
                "the checkpoint at {offset} promised a digest the file does not hold"
            );
        }
    }
    assert!(!part.exists(), "and the staged file is renamed, not left behind");
}

#[tokio::test]
async fn the_m3_credit_rhythm_is_unchanged_by_durable_checkpoints() {
    let dir = tempfile::tempdir().unwrap();
    // More chunks than the window, so credit is being paid throughout.
    let chunks = 40usize;
    let payload = binary_payload(chunks * 8);
    let sha = sha256_hex(&payload);
    let dest = dir.path().join("rhythm.bin");
    let part = dir.path().join("rhythm.bin.part");
    let (mut client, server) = tls_pair().await;

    // Deliberately out of step with credit: a checkpoint every 2 chunks while credit
    // moves every 4. If one clock drove the other, this is where it would show.
    let mut ck = seam(dir.path(), 121, &part, 16, Injected::Clean);
    let opts = ReceiveOptions {
        control: None,
        parked: None,
        checkpoints: ck.cps.take(),
    };
    let grants: Arc<StdMutex<Vec<u64>>> = Arc::new(StdMutex::new(Vec::new()));
    let mut io = Counted { inner: server, grants: grants.clone() };
    let begin = begin_payload(121, "rhythm.bin", payload.len() as u64, 8, &sha, 0);
    let receive = tokio::spawn(async move {
        receive_announced_file_with(&mut io, &begin, &dest, LONG, &mut |_| {}, &opts).await
    });

    blast(&mut client, 121, &payload, 8).await;
    receive.await.unwrap().expect("the file must arrive");
    assert!(!part.exists(), "a durable receive still renames its staged file away");

    // Every chunk except the final one counts toward a grant, and a grant is exactly
    // CREDIT_GRANT_CHUNKS of them. Same numbers M3 shipped with, durability running.
    let expected_grants = vec![CREDIT_GRANT_CHUNKS; (chunks - 1) / CREDIT_GRANT_CHUNKS as usize];
    assert_eq!(guard(&grants).clone(), expected_grants, "credit must keep M3's rhythm");
    let committed: Vec<u64> = ck
        .log()
        .iter()
        .filter(|ev| point_of(ev) == EventPoint::Committed)
        .map(offset_of)
        .collect();
    assert_eq!(
        committed.len(),
        chunks * 8 / 16,
        "and checkpoints kept their own rhythm: {:?}",
        committed
    );
}

#[tokio::test]
async fn five_megabytes_arrives_when_the_checkpoint_interval_is_four_megabytes() {
    // The deadlock the refinement was about: the M3 window is 1 MiB, so a receiver
    // that only paid credit at a 4 MiB durable checkpoint would have nothing left to
    // grant long before it ever got to one. This transfer either completes or fails
    // on its own - `LONG` bounds the wait, so a mutation that couples the two clocks
    // turns this into a timeout rather than a hung test.
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(5 << 20);
    let src = write_temp(dir.path(), "source-five-mib.bin", &payload);
    // A destination of its own: handing the receiver the sender's own name would make
    // it pick a unique one, and the test would then be watching a file that never
    // existed. The staged path is derived from what the receiver actually chose.
    let dest = dir.path().join("received-five-mib.bin");
    let part = dir.path().join("received-five-mib.bin.part");
    let (mut client, server) = tls_pair().await;

    let mut ck = seam(dir.path(), 122, &part, CHECKPOINT_BYTES, Injected::Clean);
    let opts = ReceiveOptions {
        control: None,
        parked: None,
        checkpoints: ck.cps.take(),
    };
    let grants: Arc<StdMutex<Vec<u64>>> = Arc::new(StdMutex::new(Vec::new()));
    let mut io = Counted { inner: server, grants: grants.clone() };
    let req = request(122, &src, udb_net::DEFAULT_CHUNK_SIZE);
    let mut sink = silent;
    let (report, received) = tokio::join!(
        send_transfer(&mut client, &req, &mut sink),
        async {
            let env = match io.recv_inbound().await.unwrap() {
                Inbound::Control(env) => env,
                Inbound::Data(_) => panic!("the announcement comes before any byte"),
            };
            assert_eq!(env.kind, MessageType::TransferBegin);
            let begin: TransferBeginPayload = serde_json::from_value(env.payload).unwrap();
            receive_announced_file_with(&mut io, &begin, &dest, LONG, &mut |_| {}, &opts).await
        },
    );
    let report = report.expect("a 4 MiB checkpoint must not stall a 1 MiB window");
    assert!(report.verified);
    let received = received.expect("and the receiver must agree");
    assert_eq!(received.sha256, sha256_hex(&payload));
    assert_eq!(std::fs::read(&dest).unwrap(), payload);
    assert!(!part.exists(), "five megabytes promised in two checkpoints, and staged away");

    let chunk_count = payload.len() / udb_net::DEFAULT_CHUNK_SIZE as usize;
    assert_eq!(
        guard(&grants).len(),
        (chunk_count - 1) / CREDIT_GRANT_CHUNKS as usize,
        "credit was paid at every quarter window, checkpoint or not"
    );
    let committed: Vec<u64> = ck
        .log()
        .iter()
        .filter(|ev| point_of(ev) == EventPoint::Committed)
        .map(offset_of)
        .collect();
    assert_eq!(
        committed,
        vec![CHECKPOINT_BYTES, payload.len() as u64],
        "one checkpoint at the interval, and the last chunk promised whole"
    );
}

/// Run the receiving loop to an injected death and hand back what a restart would
/// really find: the staged file as it stands, and the rows the database holds.
struct AfterCrash {
    _dir: tempfile::TempDir,
    payload: Vec<u8>,
    part: PathBuf,
    file_len: u64,
    stored: Vec<Checkpoint>,
}

async fn crash_at(stream: u64, point: EventPoint, nth: u64) -> AfterCrash {
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(64);
    let sha = sha256_hex(&payload);
    let dest = dir.path().join("crash.bin");
    let part = dir.path().join("crash.bin.part");
    let (mut client, server) = tls_pair().await;

    let mut ck = seam(dir.path(), stream, &part, 16, Injected::PanicAt(point, nth));
    let opts = ReceiveOptions {
        control: None,
        parked: None,
        checkpoints: ck.cps.take(),
    };
    let begin = begin_payload(stream, "crash.bin", payload.len() as u64, 8, &sha, 0);
    let receive = spawn_receiving(server, begin, dest.clone(), opts);

    read_accept(&mut client).await;
    blast(&mut client, stream, &payload, 8).await;
    assert!(
        receive.await.is_err(),
        "the injected crash at {point:?} #{nth} has to kill the receive task"
    );
    assert!(!dest.exists(), "a transfer that died publishes nothing");

    AfterCrash {
        file_len: disk_len(&part),
        part,
        stored: ck.stored(stream),
        _dir: dir,
        payload,
    }
}

/// The staged file and the rows a restart would find, in the shape
/// `reconcile_staged` is called with.
fn staged_now(part: &Path, payload: &[u8], chunk: u64, stored: Vec<Checkpoint>) -> StagedTransfer {
    StagedTransfer {
        part_path: part.to_path_buf(),
        size: payload.len() as u64,
        chunk_size: chunk,
        file_sha256: sha256_hex(payload),
        checkpoints: stored,
    }
}

/// Wait until the seam has committed a checkpoint at `offset`. A test that kills the session
/// right after feeding bytes would otherwise be racing the durability seam, and the outcome it
/// reports would depend on which of them won rather than on the rule under test.
async fn wait_until_stored(ck: &Checkpoints, stream: u64, offset: u64) {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        if ck.stored(stream).iter().any(|c| c.offset >= offset) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "no checkpoint at {offset} was committed for stream {stream}; stored = {:?}",
        ck.stored(stream)
    );
}

#[tokio::test]
async fn a_death_between_the_write_and_the_sync_leaves_an_uncommitted_tail() {
    let after = crash_at(123, EventPoint::BeforeSync, 3).await;
    assert!(
        after.file_len > 32 && after.file_len <= 48,
        "the loop died with a tail past the promised offset: {} bytes on disk, 32 promised",
        after.file_len
    );
    assert_eq!(
        after.stored.iter().map(|c| c.offset).collect::<Vec<_>>(),
        vec![32, 16],
        "and nothing beyond the promise was ever written down"
    );
    // How much of that tail a killed process actually left behind is the blocking
    // pool's business, not a promise this side made - which is the reason it is
    // discarded instead of resumed from. A power failure could take all of it back,
    // and the answer would have to be the same; it is.

    match reconcile_staged(&staged_now(&after.part, &after.payload, 8, after.stored.clone())) {
        StagedVerdict::Resumable { offset, prefix_sha256, truncated } => {
            assert_eq!(offset, 32, "recovery resumes from the promise, not the file");
            assert_eq!(prefix_sha256, sha256_hex(&after.payload[..32]));
            assert!(truncated, "the uncommitted tail has to go");
            assert_eq!(std::fs::read(&after.part).unwrap().len(), 32);
        }
        other => panic!("a committed checkpoint that verifies must resume: {other:?}"),
    }
}

#[tokio::test]
async fn a_death_between_the_sync_and_the_transaction_leaves_the_same_tail() {
    let after = crash_at(124, EventPoint::Synced, 3).await;
    assert_eq!(after.file_len, 48, "the bytes reached the disk...");
    assert!(
        after.stored.iter().all(|c| c.offset != 48),
        "...and the database was never told: {:?}",
        after.stored
    );
    assert_eq!(
        after.stored.iter().map(|c| c.offset).collect::<Vec<_>>(),
        vec![32, 16]
    );

    match reconcile_staged(&staged_now(&after.part, &after.payload, 8, after.stored.clone())) {
        StagedVerdict::Resumable { offset, truncated, .. } => {
            assert_eq!(offset, 32);
            assert!(truncated, "synced is not committed, and only committed is promised");
        }
        other => panic!("expected the last committed checkpoint to resume: {other:?}"),
    }
}

#[tokio::test]
async fn a_death_after_the_transaction_leaves_file_and_database_in_agreement() {
    let after = crash_at(125, EventPoint::Committed, 3).await;
    assert_eq!(after.file_len, 48);
    assert_eq!(
        after.stored.iter().map(|c| c.offset).collect::<Vec<_>>(),
        vec![48, 32, 16],
        "the promise is the last thing written, so a death after it loses nothing"
    );

    match reconcile_staged(&staged_now(&after.part, &after.payload, 8, after.stored.clone())) {
        StagedVerdict::Resumable { offset, prefix_sha256, truncated } => {
            assert_eq!(offset, 48, "exactly what was acknowledged is what continues");
            assert_eq!(prefix_sha256, sha256_hex(&after.payload[..48]));
            assert!(!truncated, "there is no uncommitted tail to throw away");
        }
        other => panic!("a consistent checkpoint must resume untouched: {other:?}"),
    }
}

#[tokio::test]
async fn a_death_before_the_first_checkpoint_leaves_nothing_to_resume_from() {
    let after = crash_at(126, EventPoint::BeforeSync, 1).await;
    assert!(
        after.file_len > 0 && after.file_len <= 16,
        "bytes on disk, and no digest that covers them: {}",
        after.file_len
    );
    assert!(after.stored.is_empty(), "the very first promise is where this transfer died");

    match reconcile_staged(&staged_now(&after.part, &after.payload, 8, after.stored.clone())) {
        StagedVerdict::Unusable { reason } => {
            assert!(reason.contains("no committed checkpoint"), "{reason}");
            assert!(!after.part.exists(), "unprovable bytes are dropped, not kept to trust");
        }
        other => panic!("a file no checkpoint vouches for is not resumable: {other:?}"),
    }
}

#[tokio::test]
async fn a_completed_transfer_ends_with_a_checkpoint_covering_the_whole_file() {
    // The interval never fires here, so the only checkpoint is the one the final chunk
    // forces. That row is what lets a restart tell "complete, not yet published" from
    // "half a file": without it, a death between the last byte and the rename would
    // have to start the whole transfer again.
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(64);
    let sha = sha256_hex(&payload);
    let dest = dir.path().join("finished.bin");
    let part = dir.path().join("finished.bin.part");
    let (mut client, server) = tls_pair().await;

    let mut ck = seam(dir.path(), 127, &part, u64::MAX, Injected::Clean);
    let opts = ReceiveOptions {
        control: None,
        parked: None,
        checkpoints: ck.cps.take(),
    };
    let begin = begin_payload(127, "finished.bin", payload.len() as u64, 8, &sha, 0);
    let receive = spawn_receiving(server, begin, dest.clone(), opts);
    read_accept(&mut client).await;
    blast(&mut client, 127, &payload, 8).await;
    receive.await.unwrap().unwrap();

    assert_eq!(ck.log(), triplet(64, &payload, 1), "one checkpoint, and it is the whole file");
    assert_eq!(
        ck.stored(127).iter().map(|c| c.offset).collect::<Vec<_>>(),
        vec![64]
    );
    assert_eq!(std::fs::read(&dest).unwrap(), payload, "and it still published normally");
    assert!(!part.exists(), "the checkpoint row does not keep the staged file alive");
}

#[tokio::test]
async fn a_confirmed_pause_is_durable_before_the_sender_is_answered() {
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(64);
    let sha = sha256_hex(&payload);
    let dest = dir.path().join("paused.bin");
    let part = dir.path().join("paused.bin.part");
    let control = TransferControl::new();
    let (mut client, mut server) = tls_pair().await;

    let mut ck = seam(dir.path(), 128, &part, u64::MAX, Injected::Clean);
    let opts = ReceiveOptions {
        control: Some(control.clone()),
        parked: None,
        checkpoints: ck.cps.take(),
    };
    let begin = begin_payload(128, "paused.bin", payload.len() as u64, 8, &sha, 0);
    let dest_in = dest.clone();
    let receive = tokio::spawn(async move {
        receive_announced_file_with(&mut server, &begin, &dest_in, LONG, &mut |_| {}, &opts).await
    });

    assert_eq!(
        read_accept(&mut client).await.window_chunks,
        udb_net::transfer::TRANSFER_WINDOW_CHUNKS as u64,
        "the window that opens before any checkpoint exists is still M3's"
    );
    for seq in 0..4u64 {
        let at = (seq as usize) * 8;
        client
            .send_chunk(&Chunk::new(128, seq, at as u64, payload[at..at + 8].to_vec(), false))
            .await
            .unwrap();
    }
    control.pause();
    assert_eq!(
        next_interesting(&mut client).await.kind,
        MessageType::TransferPause,
        "and the pause rides the same session as the bytes"
    );
    client.send_envelope(&paused_frame(128, 1, 32)).await.unwrap();
    let confirmed = next_interesting(&mut client).await;
    assert_eq!(confirmed.kind, MessageType::TransferPauseOk);
    assert_eq!(confirmed.payload["offset"], 32);
    // Read the database at the moment the sender is told this side is safe to stop.
    // The answer must not be able to outrun the promise it describes.
    assert_eq!(
        ck.stored(128).iter().map(|c| c.offset).collect::<Vec<_>>(),
        vec![32],
        "a pause the user can see is a pause that is already durable"
    );
    assert_eq!(
        disk_len(&part),
        32,
        "and with the handle closed the file really is the length that was promised"
    );

    client.send_envelope(&resume_frame(128, 1)).await.unwrap();
    let resumed = next_interesting(&mut client).await;
    assert_eq!(resumed.payload["generation"], 2, "a fresh epoch");
    for seq in 4..8u64 {
        let at = (seq as usize) * 8;
        client
            .send_chunk(&Chunk::new(128, seq, at as u64, payload[at..at + 8].to_vec(), seq == 7))
            .await
            .unwrap();
    }
    client.send_envelope(&complete_frame(128, &sha)).await.unwrap();
    assert_eq!(
        next_interesting(&mut client).await.payload["verified"],
        true,
        "a paused-and-resumed file verifies like an uninterrupted one"
    );
    let received = receive.await.unwrap().expect("the resumed transfer completes");
    assert_eq!(received.sha256, sha);

    let mut expected = triplet(32, &payload, 1).to_vec();
    expected.extend(triplet(64, &payload, 2));
    assert_eq!(
        ck.log(),
        expected,
        "the checkpoint after a resume carries the new epoch, not the one it paused on"
    );
}

#[tokio::test]
async fn an_interruption_while_paused_promises_its_offset_once() {
    // This is the state a restarted application is actually handed: the user paused, the
    // peer died, and the engine kept the partial. The pause had already promised those
    // bytes, so the interruption must not promise them a second time - and the one row
    // that exists has to be enough for recovery to continue from.
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(64);
    let sha = sha256_hex(&payload);
    let dest = dir.path().join("kept.bin");
    let part = dir.path().join("kept.bin.part");
    let control = TransferControl::new();
    let (mut client, server) = tls_pair().await;

    let mut ck = seam(dir.path(), 130, &part, u64::MAX, Injected::Clean);
    let opts = ReceiveOptions {
        control: Some(control.clone()),
        parked: None,
        checkpoints: ck.cps.take(),
    };
    let begin = begin_payload(130, "kept.bin", payload.len() as u64, 8, &sha, 0);
    let receive = spawn_receiving(server, begin, dest.clone(), opts);
    read_accept(&mut client).await;
    feed(&mut client, 130, &payload, 8, 0, 4).await;
    control.pause();
    assert_eq!(next_interesting(&mut client).await.kind, MessageType::TransferPause);
    client.send_envelope(&paused_frame(130, 1, 32)).await.unwrap();
    assert_eq!(
        next_interesting(&mut client).await.kind,
        MessageType::TransferPauseOk
    );
    wait_until_stage(&control, TransferStage::Paused).await;

    drop(client);
    let err = receive
        .await
        .unwrap()
        .expect_err("a peer that dies while this side holds a pause ends the transfer");
    assert!(
        matches!(err, NetError::Closed | NetError::Io(_)),
        "and it ends as a dead peer, not as damage: {err:?}"
    );
    assert_eq!(control.status().stage, TransferStage::Interrupted);
    assert_eq!(
        ck.log().len(),
        3,
        "the interruption must not promise the paused offset a second time: {:?}",
        ck.log()
    );
    assert_eq!(
        ck.stored(130).iter().map(|c| c.offset).collect::<Vec<_>>(),
        vec![32]
    );
    assert!(
        part.exists(),
        "a partial with a promise behind it is kept for a deliberate resume"
    );
    assert!(!dest.exists(), "and still nothing is published");

    match reconcile_staged(&staged_now(&part, &payload, 8, ck.stored(130))) {
        StagedVerdict::Resumable {
            offset,
            prefix_sha256,
            truncated,
        } => {
            assert_eq!(offset, 32, "the restart resumes from the promise that exists");
            assert_eq!(prefix_sha256, sha256_hex(&payload[..32]));
            assert!(!truncated, "and it had to discard nothing to get there");
        }
        other => panic!("a kept pause with a committed checkpoint must resume: {other:?}"),
    }
}

#[tokio::test]
async fn an_interruption_after_a_resume_promises_the_bytes_it_just_took() {
    // The harder half of the same restart: bytes arrived after the resume, so the newest
    // promise is not the pause any more. Without this checkpoint the application would
    // restart, find a longer file than its last row, and have to throw away good bytes -
    // or worse, be tempted by the length.
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(64);
    let sha = sha256_hex(&payload);
    let dest = dir.path().join("kept-longer.bin");
    let part = dir.path().join("kept-longer.bin.part");
    let control = TransferControl::new();
    let (mut client, server) = tls_pair().await;

    let mut ck = seam(dir.path(), 131, &part, u64::MAX, Injected::Clean);
    let opts = ReceiveOptions {
        control: Some(control.clone()),
        parked: None,
        checkpoints: ck.cps.take(),
    };
    let begin = begin_payload(131, "kept-longer.bin", payload.len() as u64, 8, &sha, 0);
    let receive = spawn_receiving(server, begin, dest.clone(), opts);
    read_accept(&mut client).await;
    feed(&mut client, 131, &payload, 8, 0, 4).await;
    control.pause();
    assert_eq!(next_interesting(&mut client).await.kind, MessageType::TransferPause);
    client.send_envelope(&paused_frame(131, 1, 32)).await.unwrap();
    assert_eq!(
        next_interesting(&mut client).await.kind,
        MessageType::TransferPauseOk
    );
    wait_until_stage(&control, TransferStage::Paused).await;

    client.send_envelope(&resume_frame(131, 1)).await.unwrap();
    let resumed = next_interesting(&mut client).await;
    assert_eq!(resumed.payload["generation"], 2);
    feed(&mut client, 131, &payload, 8, 4, 7).await;

    drop(client);
    let err = receive.await.unwrap().expect_err("the peer dies again, mid-stream");
    assert!(
        matches!(err, NetError::Closed | NetError::Io(_)),
        "{err:?}"
    );
    // A pause confirmed earlier is still the reason the bytes are worth keeping: that
    // is M4's rule, and M5 leaves it exactly as it was.
    assert_eq!(control.status().stage, TransferStage::Interrupted);
    let stored = ck.stored(131);
    assert_eq!(
        stored.iter().map(|c| c.offset).collect::<Vec<_>>(),
        vec![56, 32],
        "newest first, and the newer promise is the one recovery uses"
    );
    assert_eq!(
        stored[0].generation, 2,
        "the row carries the epoch its bytes arrived in, so a stale resume cannot use it"
    );
    assert_eq!(disk_len(&part), 56);

    match reconcile_staged(&staged_now(&part, &payload, 8, ck.stored(131))) {
        StagedVerdict::Resumable {
            offset,
            prefix_sha256,
            truncated,
        } => {
            assert_eq!(offset, 56);
            assert_eq!(prefix_sha256, sha256_hex(&payload[..56]));
            assert!(!truncated);
        }
        other => panic!("the bytes this side promised must be resumable: {other:?}"),
    }
}

/// Send chunks `from..to` of `payload`, none of them final, so a test can stop the
/// conversation in the middle of a file and let the peer die there.
async fn feed(
    client: &mut Client,
    stream: u64,
    payload: &[u8],
    chunk: usize,
    from: usize,
    to: usize,
) {
    for seq in from..to {
        let at = seq * chunk;
        client
            .send_chunk(&Chunk::new(
                stream,
                seq as u64,
                at as u64,
                payload[at..at + chunk].to_vec(),
                false,
            ))
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn a_database_that_refuses_a_checkpoint_stops_the_transfer() {
    // Continuing here would mean accepting bytes this device can no longer account
    // for after a restart. The honest answer is to stop, publish nothing, and keep
    // nothing that could be mistaken for progress.
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(64);
    let sha = sha256_hex(&payload);
    let dest = dir.path().join("refused.bin");
    let part = dir.path().join("refused.bin.part");
    let (mut client, server) = tls_pair().await;

    let mut ck = seam(dir.path(), 129, &part, 16, Injected::RefuseAt(2));
    let opts = ReceiveOptions {
        control: None,
        parked: None,
        checkpoints: ck.cps.take(),
    };
    let begin = begin_payload(129, "refused.bin", payload.len() as u64, 8, &sha, 0);
    let receive = spawn_receiving(server, begin, dest.clone(), opts);
    read_accept(&mut client).await;
    blast(&mut client, 129, &payload, 8).await;

    let err = receive.await.unwrap().expect_err("a refused promise ends the transfer");
    assert!(
        matches!(err, NetError::State(_)),
        "the failure is the database, not the peer: {err:?}"
    );
    assert!(err.to_string().contains("refused"), "{err}");
    assert!(
        !guard(&ck.events)
            .iter()
            .any(|ev| offset_of(ev) == 32 && point_of(ev) == EventPoint::Committed),
        "and the refused offset was never marked committed"
    );
    assert_eq!(
        ck.stored(129).iter().map(|c| c.offset).collect::<Vec<_>>(),
        vec![16],
        "the first checkpoint stands, the second one does not"
    );
    assert!(!part.exists(), "nothing unaccounted-for is left behind to be trusted");
    assert!(!dest.exists(), "and nothing is published");
}

/// §8: publication is the commit point, so the row has to say `completing` before the
/// staged file is renamed into place. A death in that window is then recovered as "finish
/// publishing this", not as "resume from a number nobody can any longer prove".
#[tokio::test]
async fn a_verified_file_is_recorded_completing_before_it_is_named() {
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(64);
    let sha = sha256_hex(&payload);
    let dest = dir.path().join("publishing.bin");
    let part = dir.path().join("publishing.bin.part");
    let order: Arc<StdMutex<Vec<String>>> = Arc::new(StdMutex::new(Vec::new()));

    let seen = order.clone();
    let part_seen = part.clone();
    let dest_seen = dest.clone();
    let mut ck = seam(dir.path(), 132, &part, u64::MAX, Injected::Clean);
    if let Some(cps) = ck.cps.as_mut() {
        cps.publishing = Some(Arc::new(move |proof: &CompletionProof| {
            // Called after the digests agreed and before the rename: this is the only
            // moment the transfer is provably finished and not yet delivered.
            assert!(
                part_seen.exists() && !dest_seen.exists(),
                "the hook must run while the bytes are still staged"
            );
            guard(&seen).push(format!("publishing:{}:{}", proof.size, &proof.file_sha256[..8]));
            Ok(())
        }));
    }
    let opts = ReceiveOptions {
        control: None,
        parked: None,
        checkpoints: ck.cps.take(),
    };
    let (mut client, server) = tls_pair().await;
    let begin = begin_payload(132, "publishing.bin", payload.len() as u64, 8, &sha, 0);
    let receive = spawn_receiving(server, begin, dest.clone(), opts);
    read_accept(&mut client).await;
    blast(&mut client, 132, &payload, 8).await;
    receive.await.unwrap().expect("a file that verifies is still delivered");

    assert_eq!(
        vec![format!("publishing:64:{}", &sha[..8])],
        guard(&order).clone(),
        "exactly one publishing record, with the size and the digest it is vouching for"
    );
    assert_eq!(std::fs::read(&dest).unwrap(), payload);
    assert!(!part.exists(), "and the staged name is gone, as it was before M5");
}

#[tokio::test]
async fn a_transfer_that_cannot_record_completing_publishes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(64);
    let sha = sha256_hex(&payload);
    let dest = dir.path().join("refused.bin");
    let part = dir.path().join("refused.bin.part");

    let mut ck = seam(dir.path(), 133, &part, u64::MAX, Injected::Clean);
    if let Some(cps) = ck.cps.as_mut() {
        cps.publishing = Some(Arc::new(|_| {
            Err(NetError::State("injected: the application cannot record completing".into()))
        }));
    }
    let opts = ReceiveOptions {
        control: None,
        parked: None,
        checkpoints: ck.cps.take(),
    };
    let (mut client, server) = tls_pair().await;
    let begin = begin_payload(133, "refused.bin", payload.len() as u64, 8, &sha, 0);
    let receive = spawn_receiving(server, begin, dest.clone(), opts);
    read_accept(&mut client).await;
    blast(&mut client, 133, &payload, 8).await;

    let err = receive.await.unwrap().expect_err("no record, no publication");
    assert!(err.to_string().contains("completing"), "{err}");
    assert!(!dest.exists(), "a file no row will ever claim is not delivered in secret");
    assert!(!part.exists(), "and its bytes are not left behind to be trusted later");
    let stored = ck.stored(133);
    assert_eq!(
        stored.iter().map(|c| c.offset).collect::<Vec<_>>(),
        vec![64],
        "the checkpoint that proved the whole file arrived still stands"
    );
}

#[tokio::test]
async fn a_sender_that_dies_without_a_pause_keeps_the_bytes_its_checkpoints_prove() {
    // #66 Test 4, on the physical pair: the phone was sending, nobody ever pressed Pause, and
    // the phone's process was killed. This PC committed three durable checkpoints - 12,582,912
    // bytes the disk had taken and a digest covered - and then deleted the staged file, because
    // `finish_failed` only treats a dead session as an interruption when a pause was confirmed.
    // The pause is M4's proof; since M5 a committed checkpoint is the same proof on its own, and
    // an unpaused transfer is the ordinary case. Android was fixed this way in `c62311f`; this is
    // the Rust half, which that commit did not mirror.
    let dir = tempfile::tempdir().unwrap();
    let payload = binary_payload(64);
    let sha = sha256_hex(&payload);
    let dest = dir.path().join("unpaused-death.bin");
    let part = dir.path().join("unpaused-death.bin.part");
    let control = TransferControl::new();
    let (mut client, server) = tls_pair().await;

    let mut ck = seam(dir.path(), 140, &part, 16, Injected::Clean);
    let opts = ReceiveOptions {
        control: Some(control.clone()),
        parked: None,
        checkpoints: ck.cps.take(),
    };
    let begin = begin_payload(140, "unpaused-death.bin", payload.len() as u64, 8, &sha, 0);
    let receive = spawn_receiving(server, begin, dest.clone(), opts);
    read_accept(&mut client).await;
    // Three chunks = 24 bytes. The 16-byte interval means one promise is already committed
    // before the death, which is the whole point: there is a durable number to keep.
    feed(&mut client, 140, &payload, 8, 0, 3).await;
    wait_until_stored(&ck, 140, 16).await;

    drop(client);
    let err = receive.await.unwrap().expect_err("the sender's process is gone");
    assert!(
        matches!(err, NetError::Closed | NetError::Io(_)),
        "{err:?}"
    );

    assert_eq!(
        TransferStage::Interrupted,
        control.status().stage,
        "a vanished sender is not a failure that discards progress: {:?}",
        control.status()
    );
    assert!(part.exists(), "the bytes a checkpoint covers are kept");
    assert_eq!(
        24,
        std::fs::metadata(&part).unwrap().len(),
        "and every byte that arrived is still there"
    );
    assert!(!dest.exists(), "a half file is never published");
    let mut promised = ck
        .stored(140)
        .iter()
        .map(|c| c.offset)
        .collect::<Vec<_>>();
    promised.sort();
    assert_eq!(
        vec![16, 24],
        promised,
        "the interruption promises what it is about to hand to a restart, before it reports"
    );

    // The point of keeping them: a restarted sender's resume has something to answer with.
    match reconcile_staged(&staged_now(&part, &payload, 8, ck.stored(140))) {
        StagedVerdict::Resumable {
            offset,
            prefix_sha256,
            truncated,
        } => {
            assert_eq!(offset, 24, "the resume continues from the promise, not the pause");
            assert_eq!(prefix_sha256, sha256_hex(&payload[..24]));
            assert!(!truncated, "and the file already ends where the promise does");
        }
        other => panic!(
            "a dead sender with a committed checkpoint must still be resumable: {other:?}"
        ),
    }
}

