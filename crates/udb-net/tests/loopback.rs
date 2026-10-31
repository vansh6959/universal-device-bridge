use std::io::Write;
use tokio::io::duplex;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use udb_net::{
    client_config, receive_file, send_file, server_config, server_name, sha256_hex, Session,
    TlsIdentity,
};
use udb_proto::{Envelope, MessageType};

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
async fn resume_from_partial_file() {
    let dir = tempfile::tempdir().unwrap();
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
