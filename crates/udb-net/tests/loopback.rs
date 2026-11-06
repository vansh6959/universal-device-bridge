use std::io::Write;
use std::time::Duration;
use tokio::io::duplex;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use udb_net::{
    client_config, receive_announced_file_with, receive_file, send_file, server_config,
    server_name, sha256_hex, Inbound, ParkedReceive, ReceiveOptions, Session, TlsIdentity,
};
use udb_proto::messages::TransferBeginPayload;
use udb_proto::{Chunk, Envelope, FrameKind, MessageType};

/// Build a TLS client+server session pair over an in-memory duplex, with the
/// client pinning the server's certificate.
async fn tls_pair() -> (
    Session<tokio_rustls::client::TlsStream<tokio::io::DuplexStream>>,
    Session<tokio_rustls::server::TlsStream<tokio::io::DuplexStream>>,
) {
    let server_id = TlsIdentity::generate().unwrap();
    let server_cfg = server_config(&server_id).unwrap();
    let client_cfg = client_config(&[server_id.ca_der.clone()]).unwrap();

    let (client_io, server_io) = duplex(64 * 1024);
    let acceptor = TlsAcceptor::from(server_cfg);
    let connector = TlsConnector::from(client_cfg);

    let (srv, cli) = tokio::join!(
        acceptor.accept(server_io),
        connector.connect(server_name(), client_io)
    );
    (Session::new(cli.unwrap()), Session::new(srv.unwrap()))
}

#[tokio::test]
async fn envelope_roundtrip_over_tls() {
    let (mut client, mut server) = tls_pair().await;
    let env = Envelope::new(MessageType::Ping, "p1", 0, serde_json::json!({}));
    let (a, b) = tokio::join!(
        client.send_envelope(&env),
        server.next_envelope()
    );
    a.unwrap();
    assert_eq!(b.unwrap().kind, MessageType::Ping);
}

#[tokio::test]
async fn wrong_pin_fails_handshake() {
    let server_id = TlsIdentity::generate().unwrap();
    let other = TlsIdentity::generate().unwrap();
    let server_cfg = server_config(&server_id).unwrap();
    // Client pins the WRONG CA.
    let client_cfg = client_config(&[other.ca_der]).unwrap();
    let (client_io, server_io) = duplex(64 * 1024);
    let acceptor = TlsAcceptor::from(server_cfg);
    let connector = TlsConnector::from(client_cfg);
    let (srv, cli) = tokio::join!(
        acceptor.accept(server_io),
        connector.connect(server_name(), client_io)
    );
    assert!(srv.is_err() || cli.is_err(), "handshake must fail on pin mismatch");
}

fn temp_file(dir: &std::path::Path, name: &str, bytes: &[u8]) -> std::path::PathBuf {
    let p = dir.join(name);
    let mut f = std::fs::File::create(&p).unwrap();
    f.write_all(bytes).unwrap();
    p
}

#[tokio::test]
async fn file_transfer_verifies_integrity() {
    let dir = tempfile::tempdir().unwrap();
    let payload: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let src = temp_file(dir.path(), "photo.bin", &payload);

    let (mut client, mut server) = tls_pair().await;
    let dest = dir.path().join("incoming/photo.bin");
    std::fs::create_dir_all(dir.path().join("incoming")).unwrap();

    let (send_res, recv_res) = tokio::join!(
        send_file(&mut client, 1, &src, 16 * 1024, 0),
        receive_file(&mut server, &dest),
    );
    let sent_sha = send_res.unwrap();
    let received = recv_res.unwrap();
    assert_eq!(received.size, payload.len() as u64);
    assert_eq!(received.sha256, sha256_hex(&payload));
    assert_eq!(received.sha256, sent_sha);
    assert_eq!(std::fs::read(&received.path).unwrap(), payload);
}

/// A sender's `resume_from` is a claim, not a fact. With no record of a paused
/// transfer behind it, this side refuses the announcement and writes nothing, which
/// is the rule M4 exists to enforce: the receiver alone decides where its own file
/// continues from.
#[tokio::test]
async fn a_resume_claim_with_nothing_to_prove_it_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let payload: Vec<u8> = (0..100_000u32).map(|i| (i % 197) as u8).collect();
    let src = temp_file(dir.path(), "claimed.bin", &payload);

    let chunk = 8 * 1024u64;
    let dest = dir.path().join("claimed-dest.bin");
    std::fs::create_dir_all(dir.path()).unwrap();

    let (mut client, mut server) = tls_pair().await;
    let (send_res, recv_res) = tokio::join!(
        send_file(&mut client, 7, &src, chunk as u32, 5 * chunk),
        receive_file(&mut server, &dest),
    );
    let send_err = send_res.expect_err("a refusal is not a delivery");
    assert!(
        send_err.to_string().contains("no paused transfer"),
        "the sender must be told why: {send_err}"
    );
    assert!(recv_res.is_err(), "the receiver refuses the claim");
    assert!(!dest.exists(), "a refused resume may not create a destination");
    assert!(
        !dir.path().join("claimed-dest.bin.part").exists(),
        "and may not leave a staged file behind either"
    );
}

/// The same transfer, resumed with the record this process parked: the staged file
/// is proven, the sender seeks to the offset named here, and the finished file has
/// the digest an uninterrupted transfer would have had.
#[tokio::test]
async fn a_parked_record_resumes_a_partial_file_to_the_same_digest() {
    let dir = tempfile::tempdir().unwrap();
    let payload: Vec<u8> = (0..100_000u32).map(|i| (i % 197) as u8).collect();
    let src = temp_file(dir.path(), "big.bin", &payload);

    let chunk = 8 * 1024u64;
    let written = 5 * chunk;
    let dest = dir.path().join("resume.bin");
    let part = dir.path().join("resume.bin.part");
    std::fs::write(&part, &payload[..written as usize]).unwrap();

    let parked = ParkedReceive {
        stream_id: 8,
        generation: 1,
        name: "big.bin".into(),
        size: payload.len() as u64,
        chunk_size: chunk as u32,
        file_sha256: sha256_hex(&payload),
        part_path: part.clone(),
        written,
        prefix_sha256: sha256_hex(&payload[..written as usize]),
    };
    let opts = ReceiveOptions {
        control: None,
        parked: Some(parked),
        ..Default::default()
    };

    let (mut client, mut server) = tls_pair().await;
    let receiver = async {
        let begin = match server.next_inbound().await.unwrap() {
            Inbound::Control(env) if env.kind == MessageType::TransferBegin => {
                serde_json::from_value::<TransferBeginPayload>(env.payload).unwrap()
            }
            other => panic!("expected the announcement, got {other:?}"),
        };
        assert_eq!(
            begin.resume_from, written,
            "the sender states its claim, and this side checks it"
        );
        receive_announced_file_with(
            &mut server,
            &begin,
            &dest,
            Duration::from_secs(10),
            &mut |_| {},
            &opts,
        )
        .await
    };
    let (send_res, recv_res) = tokio::join!(
        send_file(&mut client, 8, &src, chunk as u32, written),
        receiver,
    );
    let sent_sha = send_res.unwrap();
    let received = recv_res.unwrap();
    assert_eq!(received.size, payload.len() as u64);
    assert_eq!(received.sha256, sha256_hex(&payload));
    assert_eq!(received.sha256, sent_sha);
    assert_eq!(std::fs::read(&dest).unwrap(), payload);
    assert!(
        !part.exists(),
        "the staged file is renamed into place, not copied and left behind"
    );
}

/// A resume must name the *same transfer*, not merely the same id. A peer that
/// re-announces a different digest, size or chunking onto bytes this side wrote for
/// another file is refused before a byte is appended.
#[tokio::test]
async fn a_resume_that_reannounces_a_different_file_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let paused: Vec<u8> = (0..100_000u32).map(|i| (i % 197) as u8).collect();

    let chunk = 8 * 1024u64;
    let written = 5 * chunk;
    let dest = dir.path().join("swapped-dest.bin");
    let part = dir.path().join("swapped-dest.bin.part");
    std::fs::write(&part, &paused[..written as usize]).unwrap();

    let parked = ParkedReceive {
        stream_id: 11,
        generation: 1,
        name: "swapped.bin".into(),
        size: paused.len() as u64,
        chunk_size: chunk as u32,
        // The announcement this side actually paused on.
        file_sha256: sha256_hex(&paused),
        part_path: part.clone(),
        written,
        prefix_sha256: sha256_hex(&paused[..written as usize]),
    };
    let opts = ReceiveOptions {
        control: None,
        parked: Some(parked),
        ..Default::default()
    };

    // The same name and the same size, different bytes: one file wearing the identity
    // of the one that paused.
    let mut other: Vec<u8> = (0..100_000u32).map(|i| (i % 197) as u8).collect();
    other[0] ^= 0x01;
    let src = temp_file(dir.path(), "swapped.bin", &other);

    let (mut client, mut server) = tls_pair().await;
    let receiver = async {
        let begin = match server.next_inbound().await.unwrap() {
            Inbound::Control(env) if env.kind == MessageType::TransferBegin => {
                serde_json::from_value::<TransferBeginPayload>(env.payload).unwrap()
            }
            other => panic!("expected the announcement, got {other:?}"),
        };
        assert_eq!(begin.name, "swapped.bin", "the name is not what gives it away");
        assert_eq!(begin.size, paused.len() as u64, "nor is the size");
        assert_ne!(
            begin.file_sha256,
            sha256_hex(&paused),
            "the digest is the claim this side parked, and it does not match"
        );
        receive_announced_file_with(&mut server, &begin, &dest, Duration::from_secs(10), &mut |_| {}, &opts)
            .await
    };
    let (send_res, recv_res) = tokio::join!(
        send_file(&mut client, 11, &src, chunk as u32, written),
        receiver,
    );
    assert!(recv_res.is_err(), "a re-announced file is not the paused transfer");
    assert!(send_res.is_err(), "and the sender is told, not streamed at");
    assert!(
        part.exists(),
        "the bytes this side proved are not deleted over a claim it never accepted"
    );
    assert!(!dest.exists(), "and nothing is published");
}

/// A staged file truncated while paused is shorter than the offset this side
/// confirmed, and that is caught by its length before anything is appended.
#[tokio::test]
async fn a_truncated_staged_file_is_discarded_and_the_resume_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let payload: Vec<u8> = (0..100_000u32).map(|i| (i % 197) as u8).collect();
    let src = temp_file(dir.path(), "trunc-src.bin", &payload);

    let chunk = 8 * 1024u64;
    let written = 5 * chunk;
    let dest = dir.path().join("trunc.bin");
    let part = dir.path().join("trunc.bin.part");
    // Someone cut the staged file down after the pause.
    std::fs::write(&part, &payload[..(written - chunk) as usize]).unwrap();

    let parked = ParkedReceive {
        stream_id: 12,
        generation: 1,
        name: "trunc-src.bin".into(),
        size: payload.len() as u64,
        chunk_size: chunk as u32,
        file_sha256: sha256_hex(&payload),
        part_path: part.clone(),
        written,
        prefix_sha256: sha256_hex(&payload[..written as usize]),
    };
    let opts = ReceiveOptions {
        control: None,
        parked: Some(parked),
        ..Default::default()
    };

    let (mut client, mut server) = tls_pair().await;
    let receiver = async {
        let begin = match server.next_inbound().await.unwrap() {
            Inbound::Control(env) if env.kind == MessageType::TransferBegin => {
                serde_json::from_value::<TransferBeginPayload>(env.payload).unwrap()
            }
            other => panic!("expected the announcement, got {other:?}"),
        };
        receive_announced_file_with(
            &mut server,
            &begin,
            &dest,
            Duration::from_secs(10),
            &mut |_| {},
            &opts,
        )
        .await
    };
    let (send_res, recv_res) = tokio::join!(
        send_file(&mut client, 12, &src, chunk as u32, written),
        receiver,
    );
    assert!(recv_res.is_err(), "a file shorter than its own offset cannot be resumed");
    assert!(send_res.is_err(), "and the sender learns before it streams a file");
    assert!(!part.exists(), "the unprovable staged file is discarded");
    assert!(!dest.exists(), "and no partial file is published");
}

/// A staged file whose bytes changed while nobody was looking is not the transfer
/// this device paused, and the proof of that is its own digest.
#[tokio::test]
async fn a_tampered_staged_file_is_discarded_and_the_resume_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let payload: Vec<u8> = (0..100_000u32).map(|i| (i % 197) as u8).collect();
    let src = temp_file(dir.path(), "tampered-src.bin", &payload);

    let chunk = 8 * 1024u64;
    let written = 5 * chunk;
    let dest = dir.path().join("tampered.bin");
    let part = dir.path().join("tampered.bin.part");
    let mut lying = payload[..written as usize].to_vec();
    lying[0] ^= 0xff;
    std::fs::write(&part, &lying).unwrap();

    let parked = ParkedReceive {
        stream_id: 9,
        generation: 1,
        name: "tampered-src.bin".into(),
        size: payload.len() as u64,
        chunk_size: chunk as u32,
        file_sha256: sha256_hex(&payload),
        part_path: part.clone(),
        written,
        prefix_sha256: sha256_hex(&payload[..written as usize]),
    };
    let opts = ReceiveOptions {
        control: None,
        parked: Some(parked),
        ..Default::default()
    };

    let (mut client, mut server) = tls_pair().await;
    let receiver = async {
        let begin = match server.next_inbound().await.unwrap() {
            Inbound::Control(env) if env.kind == MessageType::TransferBegin => {
                serde_json::from_value::<TransferBeginPayload>(env.payload).unwrap()
            }
            other => panic!("expected the announcement, got {other:?}"),
        };
        receive_announced_file_with(
            &mut server,
            &begin,
            &dest,
            Duration::from_secs(10),
            &mut |_| {},
            &opts,
        )
        .await
    };
    let (send_res, recv_res) = tokio::join!(
        send_file(&mut client, 9, &src, chunk as u32, written),
        receiver,
    );
    assert!(recv_res.is_err(), "a proven-changed file cannot be resumed");
    assert!(
        send_res.is_err(),
        "and the sender learns that rather than streaming into a refusal"
    );
    assert!(!part.exists(), "the unprovable staged file is discarded");
    assert!(!dest.exists(), "and nothing is published in its place");
}

// ---------- M0: frame demultiplexing at the reader seam ----------

/// A data frame is ordinary traffic, not a broken envelope. Before the reader
/// separated kinds, `next_envelope` reported `ProtoError` for one and every
/// caller that treats a read error as a dead socket tore down the session.
#[tokio::test]
async fn a_data_frame_arrives_as_data_not_as_an_error() {
    let (mut client, mut server) = tls_pair().await;
    let chunk = Chunk::new(9, 0, 0, b"first chunk".to_vec(), false);
    let (sent, got) = tokio::join!(client.send_chunk(&chunk), server.next_inbound());
    sent.unwrap();
    match got.unwrap() {
        Inbound::Data(received) => {
            assert_eq!(received.stream_id, 9);
            assert_eq!(received.offset, 0);
            assert_eq!(received.data, b"first chunk");
            assert!(received.verify(), "the chunk digest must survive framing");
        }
        Inbound::Control(env) => panic!("a data frame came back as {:?}", env.kind),
    }
}

/// Control frames keep working through the same call, and the two kinds cannot
/// consume each other's bytes.
#[tokio::test]
async fn control_and_data_frames_are_routed_independently() {
    let (mut client, mut server) = tls_pair().await;
    let chunk = Chunk::new(3, 1, 4096, vec![7u8; 32], true);
    let env = Envelope::new(MessageType::Ping, "p1", 0, serde_json::json!({}));
    // Interleave deliberately: data, control, data. The duplex buffers all three,
    // so the reader decides the order they are classified in.
    client.send_chunk(&chunk).await.unwrap();
    client.send_envelope(&env).await.unwrap();
    client.send_chunk(&chunk).await.unwrap();

    assert!(
        matches!(server.next_inbound().await.unwrap(), Inbound::Data(_)),
        "frame 1 must be classified as data"
    );
    match server.next_inbound().await.unwrap() {
        Inbound::Control(e) => assert_eq!(e.kind, MessageType::Ping),
        Inbound::Data(_) => panic!("the control frame was swallowed by the data path"),
    }
    // The reader is still usable afterwards: nothing poisoned the decoder.
    assert!(
        matches!(server.next_inbound().await.unwrap(), Inbound::Data(_)),
        "frame 3 must still be data"
    );
}

/// Invalid framing must still fail loudly: an unknown frame kind is a protocol
/// violation, not something to skip past.
#[tokio::test]
async fn an_unknown_frame_kind_fails_safely() {
    let server_id = TlsIdentity::generate().unwrap();
    let server_cfg = server_config(&server_id).unwrap();
    let client_cfg = client_config(&[server_id.ca_der.clone()]).unwrap();
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);
    let connector = tokio_rustls::TlsConnector::from(client_cfg);
    let (srv, cli) = tokio::join!(
        acceptor.accept(server_io),
        connector.connect(server_name(), client_io)
    );
    let mut server = Session::new(srv.unwrap());
    let mut raw = cli.unwrap();

    use tokio::io::AsyncWriteExt;
    // u32 length | kind 0x77 (never assigned) | payload
    let mut junk = Vec::new();
    junk.extend_from_slice(&2u32.to_be_bytes());
    junk.push(0x77);
    junk.extend_from_slice(b"hi");
    raw.write_all(&junk).await.unwrap();
    raw.flush().await.unwrap();

    let err = server.next_inbound().await.unwrap_err();
    assert!(
        matches!(err, udb_net::NetError::Proto(_)),
        "an unknown kind must surface as a protocol error, got {err:?}"
    );
}

/// A frame that exceeds its kind's limit is refused rather than buffered.
#[tokio::test]
async fn an_oversized_frame_is_refused() {
    let oversized = vec![0u8; udb_proto::frame::MAX_CONTROL_FRAME + 1];
    let err = udb_proto::frame::encode(FrameKind::Control, &oversized).unwrap_err();
    assert!(
        matches!(err, udb_proto::ProtoError::TooLarge { .. }),
        "expected a size refusal, got {err:?}"
    );
}

// ---------------------------------------------------------------- the restarted sender
//
// Everything above resumes a transfer the same process parked. These runs are the M5 case:
// the sender's process is gone, its offer is rebuilt from a real journal row by a real startup
// recovery pass, and the number it carries is only a hint - the receiver answers with the
// offset it can prove, and that answer is where bytes restart.

use std::sync::{Arc, Mutex};
use udb_core::store::{DeviceRecord, Store, TrustStatus, TransferRecord};
use udb_net::journal::{Journal, Sent};
use udb_net::restore::{self, PathSources, Recovered};
use udb_net::{send_transfer, TransferRequest, TransferStage};

/// The two databases and the two file trees one transfer needs, on one disk.
struct Pair {
    dir: tempfile::TempDir,
    sender_store: Arc<Mutex<Store>>,
}

impl Pair {
    fn new(name: &str) -> Self {
        let dir = tempfile::Builder::new()
            .prefix(&format!("udb-restart-{name}-"))
            .tempdir()
            .unwrap();
        let sender_store = Arc::new(Mutex::new(Store::open(dir.path().join("sender.sqlite")).unwrap()));
        let mut device = DeviceRecord::new("peer-a".into(), "OnePlus".into(), "android".into(), vec![1, 2, 3]);
        device.trust_status = TrustStatus::Trusted;
        device.paired = true;
        sender_store.lock().unwrap().upsert_device(&device).unwrap();
        sender_store
            .lock()
            .unwrap()
            .set_trust("peer-a", TrustStatus::Trusted, 1)
            .unwrap();
        std::fs::create_dir_all(dir.path().join("incoming")).unwrap();
        Self { dir, sender_store }
    }

    fn source(&self, name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let path = self.dir.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    fn staged(&self, name: &str) -> std::path::PathBuf {
        self.dir.path().join("incoming").join(format!("{name}.part"))
    }

    fn dest(&self, name: &str) -> std::path::PathBuf {
        self.dir.path().join("incoming").join(name)
    }

    fn sender_row(&self, stream: u64) -> TransferRecord {
        self.sender_store
            .lock()
            .unwrap()
            .get_transfer(stream, "peer-a")
            .unwrap()
            .expect("the sender wrote its row")
    }

    /// The sender's process dying mid-transfer, as the journal records it.
    fn kill_sender_at(&self, stream: u64, source: &std::path::Path, payload: &[u8], framed: u64) {
        let journal = Journal::new(self.sender_store.clone());
        journal
            .sending(&Sent {
                peer_id: "peer-a".into(),
                stream_id: stream,
                name: source.file_name().unwrap().to_string_lossy().into_owned(),
                size: payload.len() as u64,
                chunk_size: CHUNK,
                file_sha256: sha256_hex(payload),
                source_ref: source.to_string_lossy().into_owned(),
                dest_path: String::new(),
                proven: 0,
                generation: 0,
            })
            .unwrap();
        journal.stage(
            stream,
            "peer-a",
            TransferStage::Interrupted,
            framed,
            1,
            Some("the session went away"),
        );
    }

    /// The sender restarting: the pass that runs before any window opens.
    fn restart(&self) -> restore::Report {
        let store = self.sender_store.lock().unwrap();
        restore::run(&store, 5_000, &PathSources::new()).unwrap()
    }
}

const CHUNK: u64 = 8 * 1024;

fn payload_of(len: usize) -> Vec<u8> {
    (0..len as u32).map(|i| (i % 197) as u8).collect()
}

/// A sender whose process died rebuilds its offer from the journal, and the resumed
/// transfer lands byte-identical to one that never stopped.
#[tokio::test]
async fn a_restarted_sender_resumes_from_what_the_receiver_proves() {
    let world = Pair::new("resume-loop");
    let payload = payload_of((12 * CHUNK) as usize);
    let src = world.source("clip.bin", &payload);
    let written = 5 * CHUNK;
    std::fs::write(world.staged("clip.bin"), &payload[..written as usize]).unwrap();
    world.kill_sender_at(30, &src, &payload, 9 * CHUNK);

    // The hint the dead process left is larger than what the receiver can prove. That is the
    // normal case, not an error: a credit window's worth of framed bytes never landed.
    let report = world.restart();
    let Recovered::Resumable { stream_id, offset, .. } = &report.outcomes[0] else {
        panic!("a restarted sender has to be offered its hint: {:?}", report.outcomes);
    };
    assert_eq!(*offset, 9 * CHUNK, "the offer is the hint this side framed");
    let parked = restore::parked_send(&world.sender_row(*stream_id), *offset).expect("a valid source");
    assert_eq!(parked.stream_id, 30, "the same stream id the peer knows the file by");

    let opts = ReceiveOptions {
        control: None,
        parked: Some(ParkedReceive {
            stream_id: 30,
            generation: 1,
            name: "clip.bin".into(),
            size: payload.len() as u64,
            chunk_size: CHUNK as u32,
            file_sha256: sha256_hex(&payload),
            part_path: world.staged("clip.bin"),
            written,
            prefix_sha256: sha256_hex(&payload[..written as usize]),
        }),
        ..Default::default()
    };

    let (mut client, mut server) = tls_pair().await;
    let dest = world.dest("clip.bin");
    let req = TransferRequest::new(parked.stream_id, &src, CHUNK as u32);
    let mut req = req;
    req.resume_from = parked.hint;
    let sender = async { send_transfer(&mut client, &req, &mut |_| {}).await };
    let receiver = async {
        let begin = match server.next_inbound().await.unwrap() {
            Inbound::Control(env) if env.kind == MessageType::TransferBegin => {
                serde_json::from_value::<TransferBeginPayload>(env.payload).unwrap()
            }
            other => panic!("expected the announcement, got {other:?}"),
        };
        assert_eq!(
            begin.resume_from,
            parked.hint,
            "the announcement carries the hint, offered as a claim"
        );
        assert_eq!(begin.file_sha256, sha256_hex(&payload), "re-hashed on the way, not replayed");
        receive_announced_file_with(&mut server, &begin, &dest, Duration::from_secs(10), &mut |_| {}, &opts)
            .await
    };
    let (send_res, recv_res) = tokio::join!(sender, receiver);
    let report = send_res.expect("the send completes");
    let received = recv_res.expect("the receive completes");
    assert!(report.verified && received.sha256 == sha256_hex(&payload));
    assert_eq!(std::fs::read(&dest).unwrap(), payload, "byte-identical to an uninterrupted run");
    // That the file is whole *and* byte-identical is what proves where this side seeked: the
    // receiver refuses any chunk whose offset is not exactly the next byte after what it
    // holds, so a sender that sought to its own 9-chunk hint instead of this side's 5 would
    // have failed on integrity rather than delivered.
    assert_eq!(
        report.bytes_sent,
        payload.len() as u64,
        "the report counts the whole file, the receiver's bytes included"
    );
}

/// The receiver's answer is the only number a continuing send starts from. A hint that
/// understates the peer's file is corrected upward, and the sender does not resend bytes
/// the receiver already holds.
#[tokio::test]
async fn a_hint_below_the_receivers_proof_is_raised_to_it() {
    let world = Pair::new("hint-behind");
    let payload = payload_of((12 * CHUNK) as usize);
    let src = world.source("clip.bin", &payload);
    let written = 7 * CHUNK;
    std::fs::write(world.staged("clip.bin"), &payload[..written as usize]).unwrap();
    world.kill_sender_at(31, &src, &payload, 2 * CHUNK);

    let report = world.restart();
    let Recovered::Resumable { stream_id, offset, .. } = &report.outcomes[0] else {
        panic!("{:?}", report.outcomes);
    };
    let parked = restore::parked_send(&world.sender_row(*stream_id), *offset).expect("a valid source");
    assert_eq!(parked.hint, 2 * CHUNK, "the hint says less than the receiver holds");

    let opts = ReceiveOptions {
        control: None,
        parked: Some(ParkedReceive {
            stream_id: 31,
            generation: 1,
            name: "clip.bin".into(),
            size: payload.len() as u64,
            chunk_size: CHUNK as u32,
            file_sha256: sha256_hex(&payload),
            part_path: world.staged("clip.bin"),
            written,
            prefix_sha256: sha256_hex(&payload[..written as usize]),
        }),
        ..Default::default()
    };
    let (mut client, mut server) = tls_pair().await;
    let dest = world.dest("clip.bin");
    let mut req = TransferRequest::new(parked.stream_id, &src, CHUNK as u32);
    req.resume_from = parked.hint;
    // Where this side actually begins framing. The engine reports its absolute position after
    // each chunk, so the first streaming tick is one chunk past the offset it seeked to -
    // which must be this device's own proven number, not the smaller one the sender claimed.
    let seeked = Arc::new(std::sync::Mutex::new(None::<u64>));
    let seen = seeked.clone();
    let sender = async {
        let mut first = true;
        send_transfer(&mut client, &req, &mut |p| {
            if p.stage == TransferStage::Streaming && p.bytes_sent > 0 && first {
                first = false;
                *seen.lock().unwrap() = Some(p.bytes_sent);
            }
        })
        .await
    };
    let receiver = async {
        let begin = match server.next_inbound().await.unwrap() {
            Inbound::Control(env) => serde_json::from_value::<TransferBeginPayload>(env.payload).unwrap(),
            other => panic!("expected the announcement, got {other:?}"),
        };
        receive_announced_file_with(&mut server, &begin, &dest, Duration::from_secs(10), &mut |_| {}, &opts)
            .await
    };
    let (send_res, recv_res) = tokio::join!(sender, receiver);
    send_res.expect("the send completes");
    recv_res.expect("the receive completes");
    assert_eq!(
        seeked.lock().unwrap().take(),
        Some(written + CHUNK),
        "the sender seeked to the offset this side proved ({}), not to the hint it offered \
         ({})",
        written,
        parked.hint,
    );
    assert_eq!(std::fs::read(&dest).unwrap(), payload);
}

/// A refusal has to end in a state, not in the offer that was just refused. The receiver
/// holds no record for this stream, so it declines - and the sender's terminal write leaves
/// the row `failed`, which no later pass will mistake for something resumable.
#[tokio::test]
async fn a_restarted_send_refused_for_want_of_a_record_lands_in_a_state() {
    let world = Pair::new("no-record");
    let payload = payload_of((4 * CHUNK) as usize);
    let src = world.source("clip.bin", &payload);
    world.kill_sender_at(32, &src, &payload, 2 * CHUNK);

    let report = world.restart();
    let Recovered::Resumable { stream_id, offset, .. } = &report.outcomes[0] else {
        panic!("{:?}", report.outcomes);
    };
    let parked = restore::parked_send(&world.sender_row(*stream_id), *offset).expect("a valid source");

    let (mut client, mut server) = tls_pair().await;
    let dest = world.dest("clip.bin");
    let mut req = TransferRequest::new(parked.stream_id, &src, CHUNK as u32);
    req.resume_from = parked.hint;
    let journal = Journal::new(world.sender_store.clone());
    let sender = async {
        let outcome = send_transfer(&mut client, &req, &mut |_| {}).await;
        // What the application does with the engine's answer, on the same journal.
        journal.stage(32, "peer-a", TransferStage::Failed, 2 * CHUNK, 0, outcome.as_ref().err().map(|e| e.to_string()).as_deref());
        outcome
    };
    let receiver = async {
        let begin = match server.next_inbound().await.unwrap() {
            Inbound::Control(env) => serde_json::from_value::<TransferBeginPayload>(env.payload).unwrap(),
            other => panic!("expected the announcement, got {other:?}"),
        };
        // No `parked` here: this side cannot account for the claim.
        let opts = ReceiveOptions::default();
        receive_announced_file_with(&mut server, &begin, &dest, Duration::from_secs(10), &mut |_| {}, &opts).await
    };
    let (send_res, recv_res) = tokio::join!(sender, receiver);
    let err = send_res.expect_err("an unprovable claim is refused");
    assert!(err.to_string().contains("no paused transfer"), "{err}");
    assert!(recv_res.is_err(), "the receiver refuses rather than trusts");
    assert!(!dest.exists() && !world.staged("clip.bin").exists(), "a refusal writes nothing");
    let row = world.sender_row(32);
    assert_eq!(udb_core::store::STATUS_FAILED, row.status, "the refused send is settled, not left interrupted");
    assert_eq!(
        0, row.durable_offset,
        "and it is not left carrying a durability this side never proved"
    );
    assert!(
        !matches!(world.restart().outcomes.first(), Some(Recovered::Resumable { .. })),
        "a failed row is not offered again by the next startup"
    );
}

/// A hint is not a receipt for a peer that is gone. When the session dies during the
/// negotiation of a restarted send, the ending is an interruption with a fresh offer -
/// never the "cancelled by the user" a dead process used to be filed as.
#[tokio::test]
async fn a_restarted_send_whose_peer_dies_mid_negotiation_is_an_interruption() {
    let world = Pair::new("peer-gone");
    let payload = payload_of((4 * CHUNK) as usize);
    let src = world.source("clip.bin", &payload);
    world.kill_sender_at(33, &src, &payload, 2 * CHUNK);

    let report = world.restart();
    let Recovered::Resumable { stream_id, offset, .. } = &report.outcomes[0] else {
        panic!("{:?}", report.outcomes);
    };
    let parked = restore::parked_send(&world.sender_row(*stream_id), *offset).expect("a valid source");

    let (mut client, server) = tls_pair().await;
    drop(server); // the peer's process is gone before it can answer
    let journal = Journal::new(world.sender_store.clone());
    let control = udb_net::TransferControl::new();
    let mut req = TransferRequest::new(parked.stream_id, &src, CHUNK as u32);
    req.resume_from = parked.hint;
    req.control = Some(control.clone());
    let err = send_transfer(&mut client, &req, &mut |_| {})
        .await
        .expect_err("a dead peer answers nothing");
    journal.stage(33, "peer-a", control.stage(), control.status().offset, 0, Some(&err.to_string()));
    assert_eq!(
        TransferStage::Interrupted,
        control.stage(),
        "a vanished process is an interruption, never the cancellation a dead peer used to \
         be filed as: {:?}",
        control.stage()
    );
    assert_eq!(
        udb_core::store::STATUS_INTERRUPTED,
        world.sender_row(33).status,
        "and the row says the same word the control does"
    );
    let second = world.restart();
    match &second.outcomes[0] {
        Recovered::Resumable { offset, .. } => assert_eq!(
            *offset,
            2 * CHUNK,
            "the offer survives a failed resume: a hint is not spent by being unanswered"
        ),
        other => panic!("the send is still resumable, got {other:?}"),
    }
}

/// A restarted send is the same transfer, not a new one: the stream id the peer knows the
/// file by is kept, and the epoch it opens is the receiver's next one - which is what makes
/// a late control frame from the dead attempt unanswerable rather than dangerous.
#[tokio::test]
async fn a_restarted_send_keeps_its_stream_and_opens_the_next_generation() {
    let world = Pair::new("resume-epoch");
    let payload = payload_of(12 * CHUNK as usize);
    let src = world.source("clip.bin", &payload);
    let written = 5 * CHUNK;
    std::fs::write(world.staged("clip.bin"), &payload[..written as usize]).unwrap();
    world.kill_sender_at(34, &src, &payload, 6 * CHUNK);

    let report = world.restart();
    let Recovered::Resumable { stream_id, offset, .. } = &report.outcomes[0] else {
        panic!("{:?}", report.outcomes);
    };
    let parked = restore::parked_send(&world.sender_row(*stream_id), *offset).expect("a valid source");

    let (mut client, mut server) = tls_pair().await;
    let dest = world.dest("clip.bin");
    let sender_control = udb_net::TransferControl::new();
    let receiver_control = udb_net::TransferControl::new();
    let mut req = TransferRequest::new(parked.stream_id, &src, CHUNK as u32);
    req.resume_from = parked.hint;
    req.control = Some(sender_control.clone());
    let opts = ReceiveOptions {
        control: Some(receiver_control.clone()),
        parked: Some(ParkedReceive {
            stream_id: 34,
            generation: 1,
            name: "clip.bin".into(),
            size: payload.len() as u64,
            chunk_size: CHUNK as u32,
            file_sha256: sha256_hex(&payload),
            part_path: world.staged("clip.bin"),
            written,
            prefix_sha256: sha256_hex(&payload[..written as usize]),
        }),
        ..Default::default()
    };
    let sender = async { send_transfer(&mut client, &req, &mut |_| {}).await };
    let receiver = async {
        let begin = match server.next_inbound().await.unwrap() {
            Inbound::Control(env) if env.kind == MessageType::TransferBegin => {
                serde_json::from_value::<TransferBeginPayload>(env.payload).unwrap()
            }
            other => panic!("expected the announcement, got {other:?}"),
        };
        assert_eq!(begin.stream_id, 34, "the announcement is about the same transfer");
        receive_announced_file_with(&mut server, &begin, &dest, Duration::from_secs(10), &mut |_| {}, &opts)
            .await
    };
    let (send_res, recv_res) = tokio::join!(sender, receiver);
    assert!(send_res.expect("the send completes").verified);
    recv_res.expect("the receive completes");
    assert_eq!(
        receiver_control.status().generation,
        2,
        "the receiver opened the epoch after the one that died"
    );
    assert_eq!(
        sender_control.status().generation,
        receiver_control.status().generation,
        "and both sides agree on which generation the resumed bytes ran in"
    );
}

/// The second press is the case a user causes by clicking Resume twice. The first delivered
/// the file and spent the stream's parked record, so the second re-announcement is refused
/// rather than appending the file to itself.
#[tokio::test]
async fn a_resumed_send_cannot_be_resumed_a_second_time() {
    let world = Pair::new("resume-twice");
    let payload = payload_of(6 * CHUNK as usize);
    let src = world.source("clip.bin", &payload);
    let written = 3 * CHUNK;
    std::fs::write(world.staged("clip.bin"), &payload[..written as usize]).unwrap();
    world.kill_sender_at(35, &src, &payload, 4 * CHUNK);

    let report = world.restart();
    let Recovered::Resumable { stream_id, offset, .. } = &report.outcomes[0] else {
        panic!("{:?}", report.outcomes);
    };
    let parked = restore::parked_send(&world.sender_row(*stream_id), *offset).expect("a valid source");

    /// One attempt over a fresh session pair. `provable` says whether this side still holds
    /// the record the claim needs - the second attempt does not, because it spent it.
    async fn attempt(
        world: &Pair,
        src: &std::path::Path,
        payload: &[u8],
        parked: &restore::ParkedSend,
        written: u64,
        provable: bool,
    ) -> (
        Result<udb_net::TransferReport, udb_net::NetError>,
        Result<(), udb_net::NetError>,
    ) {
        let (mut client, mut server) = tls_pair().await;
        let dest = world.dest("clip.bin");
        let mut req = TransferRequest::new(parked.stream_id, src, CHUNK as u32);
        req.resume_from = parked.hint;
        let record = provable.then(|| ParkedReceive {
            stream_id: parked.stream_id,
            generation: 1,
            name: "clip.bin".into(),
            size: payload.len() as u64,
            chunk_size: CHUNK as u32,
            file_sha256: sha256_hex(payload),
            part_path: world.staged("clip.bin"),
            written,
            prefix_sha256: sha256_hex(&payload[..written as usize]),
        });
        let opts = ReceiveOptions { control: None, parked: record, ..Default::default() };
        let journal = Journal::new(world.sender_store.clone());
        let sender = async {
            let outcome = send_transfer(&mut client, &req, &mut |_| {}).await;
            // What the application writes when the engine answers: a delivery lands as done,
            // a refusal as the failure it is. Never left in `interrupted`.
            journal.stage(
                parked.stream_id,
                "peer-a",
                if outcome.is_ok() { TransferStage::Done } else { TransferStage::Failed },
                payload.len() as u64,
                0,
                outcome.as_ref().err().map(|e| e.to_string()).as_deref(),
            );
            journal.announced_digest(parked.stream_id, "peer-a", &sha256_hex(payload));
            outcome
        };
        let receiver = async {
            let begin = match server.next_inbound().await {
                Ok(Inbound::Control(env)) => {
                    serde_json::from_value::<TransferBeginPayload>(env.payload).unwrap()
                }
                Ok(other) => panic!("expected the announcement, got {other:?}"),
                Err(e) => panic!("the announcement never arrived: {e}"),
            };
            receive_announced_file_with(&mut server, &begin, &dest, Duration::from_secs(10), &mut |_| {}, &opts)
                .await
            .map(|_| ())
        };
        let (send_res, recv_res) = tokio::join!(sender, receiver);
        (send_res, recv_res)
    }

    let (send_res, recv_res) = attempt(&world, &src, &payload, &parked, written, true).await;
    assert!(send_res.expect("the first resume delivers").verified);
    recv_res.expect("the first receive delivers");
    assert!(
        !matches!(world.restart().outcomes.first(), Some(Recovered::Resumable { .. })),
        "a delivered send is not offered again"
    );

    // The same claim, with the record spent: refused, and nothing appended to the file the
    // user already has.
    let before = std::fs::read(world.dest("clip.bin")).unwrap();
    let (send_res, recv_res) = attempt(&world, &src, &payload, &parked, written, false).await;
    let err = send_res.expect_err("a spent stream cannot be resumed again");
    assert!(err.to_string().contains("no paused transfer"), "{err}");
    assert!(recv_res.is_err(), "the receiver refuses the second claim");
    assert_eq!(
        std::fs::read(world.dest("clip.bin")).unwrap(),
        before,
        "and the delivered file is not touched by a refusal"
    );
}

/// Recovery hands the user a Resume; it must hand them a Cancel too. A cancelled resumed
/// send ends cancelled on both sides, publishes nothing, and leaves no offer behind - the
/// bytes over there are the peer's to keep or drop, not a resume waiting.
#[tokio::test]
async fn a_resumed_send_can_be_cancelled_after_recovery() {
    let world = Pair::new("resume-cancel");
    let payload = payload_of(64 * CHUNK as usize);
    let src = world.source("clip.bin", &payload);
    let written = 2 * CHUNK;
    std::fs::write(world.staged("clip.bin"), &payload[..written as usize]).unwrap();
    world.kill_sender_at(36, &src, &payload, 3 * CHUNK);

    let report = world.restart();
    let Recovered::Resumable { stream_id, offset, .. } = &report.outcomes[0] else {
        panic!("{:?}", report.outcomes);
    };
    let parked = restore::parked_send(&world.sender_row(*stream_id), *offset).expect("a valid source");

    let (mut client, mut server) = tls_pair().await;
    let dest = world.dest("clip.bin");
    let control = udb_net::TransferControl::new();
    let mut req = TransferRequest::new(parked.stream_id, &src, CHUNK as u32);
    req.resume_from = parked.hint;
    req.control = Some(control.clone());
    let opts = ReceiveOptions {
        control: None,
        parked: Some(ParkedReceive {
            stream_id: 36,
            generation: 1,
            name: "clip.bin".into(),
            size: payload.len() as u64,
            chunk_size: CHUNK as u32,
            file_sha256: sha256_hex(&payload),
            part_path: world.staged("clip.bin"),
            written,
            prefix_sha256: sha256_hex(&payload[..written as usize]),
        }),
        ..Default::default()
    };
    let journal = Journal::new(world.sender_store.clone());
    let press = control.clone();
    let sender = async {
        let outcome = send_transfer(&mut client, &req, &mut |p| {
            // Press Cancel once the resumed run has really started moving bytes.
            if p.stage == TransferStage::Streaming && p.bytes_sent > written + 8 * CHUNK {
                press.cancel();
            }
        })
        .await;
        let status = control.status();
        journal.stage(36, "peer-a", status.stage, status.offset, status.generation, status.message.as_deref());
        outcome
    };
    let receiver = async {
        let begin = match server.next_inbound().await.unwrap() {
            Inbound::Control(env) if env.kind == MessageType::TransferBegin => {
                serde_json::from_value::<TransferBeginPayload>(env.payload).unwrap()
            }
            other => panic!("expected the announcement, got {other:?}"),
        };
        receive_announced_file_with(&mut server, &begin, &dest, Duration::from_secs(10), &mut |_| {}, &opts)
            .await
    };
    let (send_res, recv_res) = tokio::join!(sender, receiver);
    send_res.expect_err("the resumed send ends cancelled");
    assert_eq!(TransferStage::Cancelled, control.stage());
    assert!(recv_res.is_err(), "the receiver stops with the cancel it was told about");
    assert!(!dest.exists(), "a cancelled transfer publishes nothing");
    let row = world.sender_row(36);
    assert_eq!(udb_core::store::STATUS_CANCELLED, row.status);
    assert_eq!(0, row.durable_offset, "and a cancelled send proves nothing");
    assert!(
        !matches!(world.restart().outcomes.first(), Some(Recovered::Resumable { .. })),
        "a cancelled row is not re-offered by the next startup"
    );
}
