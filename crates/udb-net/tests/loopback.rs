use std::io::Write;
use tokio::io::duplex;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use udb_net::{
    client_config, receive_file, send_file, server_config, server_name, sha256_hex, Inbound,
    Session, TlsIdentity,
};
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

#[tokio::test]
async fn resume_from_partial_file() {    let dir = tempfile::tempdir().unwrap();
    let payload: Vec<u8> = (0..100_000u32).map(|i| (i % 197) as u8).collect();
    let src = temp_file(dir.path(), "big.bin", &payload);

    // Pre-seed the destination with the first 40 KiB (chunk-aligned).
    let chunk = 8 * 1024u64;
    let resume_from = 5 * chunk; // 40960
    let dest = dir.path().join("resume.bin");
    std::fs::write(&dest, &payload[..resume_from as usize]).unwrap();

    let (mut client, mut server) = tls_pair().await;
    let (send_res, recv_res) = tokio::join!(
        send_file(&mut client, 7, &src, chunk as u32, resume_from),
        receive_file(&mut server, &dest),
    );
    send_res.unwrap();
    let received = recv_res.unwrap();
    assert_eq!(received.size, payload.len() as u64);
    assert_eq!(received.sha256, sha256_hex(&payload));
    assert_eq!(std::fs::read(&dest).unwrap(), payload);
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
