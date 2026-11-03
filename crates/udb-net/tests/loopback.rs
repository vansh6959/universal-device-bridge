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
