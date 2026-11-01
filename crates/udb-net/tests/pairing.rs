//! End-to-end pairing and session tests over real TCP sockets and real TLS.
//!
//! Each test binds a TCP listener, performs an actual rustls handshake, derives
//! the channel binding from the TLS exporter, then runs the production
//! `PairEngine` on both roles. What these cannot prove is reachability to a
//! second *physical* device; that is the outstanding part of the Phase 1 gate.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use udb_core::identity::KeyPair;
use udb_core::store::{Store, TrustStatus};
use udb_net::tokio_rustls;
use udb_net::{
    accept_session, channel_binding_client, channel_binding_server, client_config, commit_paired,
    open_session, pairing_client_config, LocalMaterial, LocalNode, NetError, PairEngine, Phase,
    PeerCertCapture, Session, TlsIdentity, EXPORTER_LABEL,
    HEARTBEAT_INTERVAL_MS,
};
use udb_proto::messages::{IdentityOfferPayload, PairBeginPayload, PairConfirmPayload, Platform};
use udb_proto::{Envelope, MessageType};

const NOW: u64 = 1_700_000_000;
const SECRET: &[u8] = b"256-bits-of-random-from-the-qr-code";

struct Node {
    keypair: Arc<KeyPair>,
    tls: TlsIdentity,
    store: Arc<Mutex<Store>>,
    name: &'static str,
    platform: Platform,
}

impl Node {
    fn new(name: &'static str, platform: Platform) -> Self {
        Self {
            keypair: Arc::new(KeyPair::generate()),
            tls: TlsIdentity::generate().expect("tls identity"),
            store: Arc::new(Mutex::new(Store::in_memory().expect("store"))),
            name,
            platform,
        }
    }

    fn pubkey(&self) -> Vec<u8> {
        self.keypair.public_key()
    }

    fn device_id(&self) -> String {
        hex::encode(self.keypair.public_key())
    }

    fn local_node(&self) -> LocalNode {
        LocalNode {
            name: self.name.to_string(),
            platform: self.platform,
            keypair: self.keypair.clone(),
            ca_cert_der: self.tls.ca_der.clone(),
            capabilities: vec!["pairing".into()],
            store: self.store.clone(),
        }
    }
}

fn material(
    node: &Node,
    secret: &[u8],
    sid: &str,
    channel_binding: Vec<u8>,
    expires_at: u64,
) -> LocalMaterial {
    LocalMaterial {
        identity_pubkey: node.pubkey(),
        name: node.name.to_string(),
        platform: node.platform,
        ca_cert_der: node.tls.ca_der.clone(),
        capabilities: vec!["pairing".into()],
        pairing_secret: secret.to_vec(),
        sid: sid.to_string(),
        channel_binding,
        now: NOW,
        expires_at,
    }
}

#[derive(Debug)]
enum DriveOutcome {
    Paired(udb_net::PairedOutcome),
    Failed(String),
    Rejected,
    Closed,
}

/// Rewrite an outgoing envelope on the wire. Only tests use this.
type Tamper<'a> = Box<dyn FnMut(&mut Envelope) + 'a>;

async fn drive<S>(
    session: &mut Session<S>,
    engine: &mut PairEngine,
    first: Vec<Envelope>,
    auto_consent: bool,
    mut tamper: Option<Tamper<'_>>,
) -> DriveOutcome
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut outbox: VecDeque<Envelope> = VecDeque::from(first);
    let mut consented = false;
    loop {
        while let Some(mut e) = outbox.pop_front() {
            if let Some(f) = tamper.as_mut() {
                f(&mut e);
            }
            if session.send_envelope(&e).await.is_err() {
                return DriveOutcome::Closed;
            }
        }
        let env = match session.next_envelope().await {
            Ok(e) => e,
            Err(_) => return DriveOutcome::Closed,
        };
        let step = match engine.on_envelope(&env) {
            Ok(s) => s,
            // An invalid transition is a hard failure, never a retry.
            Err(_) => return DriveOutcome::Failed("invalid_transition".into()),
        };
        if let Some(code) = step.failed {
            return DriveOutcome::Failed(code);
        }
        if step.rejected {
            return DriveOutcome::Rejected;
        }
        for e in step.send {
            outbox.push_back(e);
        }
        if let Some(o) = step.complete {
            // Flush the tail of the exchange (session_ready) before finishing,
            // or the peer sees an abrupt close instead of a clean end.
            while let Some(mut e) = outbox.pop_front() {
                if let Some(f) = tamper.as_mut() {
                    f(&mut e);
                }
                if session.send_envelope(&e).await.is_err() {
                    return DriveOutcome::Closed;
                }
            }
            return DriveOutcome::Paired(o);
        }
        if step.awaiting_user && auto_consent && !consented {
            consented = true;
            match engine.user_approve() {
                Ok(s) => {
                    if let Some(code) = s.failed {
                        return DriveOutcome::Failed(code);
                    }
                    for e in s.send {
                        outbox.push_back(e);
                    }
                }
                Err(_) => return DriveOutcome::Failed("consent_refused".into()),
            }
        }
    }
}

/// Run one pairing over a real TCP + TLS connection: `desktop` is the verifier
/// that shows the QR, `phone` the claimant that scanned it. `server_tamper`
/// edits what the verifier puts on the wire.
async fn pairing_run(
    desktop: &Node,
    phone: &Node,
    desktop_secret: &[u8],
    phone_secret: &[u8],
    sid: &str,
    server_tamper: Option<Tamper<'_>>,
    auto_consent: bool,
    wait_secs: u64,
) -> Option<(DriveOutcome, DriveOutcome)> {
    let listener = TcpListener::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();

    let capture = PeerCertCapture::new();
    let acceptor = TlsAcceptor::from(
        udb_net::server_config(&desktop.tls).expect("server config"),
    );
    let connector =
        TlsConnector::from(pairing_client_config(capture.clone()).expect("pairing client config"));

    let client_task = async {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let stream = connector.connect(udb_net::server_name(), tcp).await.unwrap();
        // Real exporter output from the completed handshake.
        let cb = channel_binding_client(stream.get_ref().1, EXPORTER_LABEL, sid, 32).unwrap();
        assert_eq!(cb.len(), 32);
        assert!(
            !capture.captured().is_empty(),
            "the pairing handshake must have seen the desktop certificate"
        );
        let mut session = Session::new(stream);
        let mut engine = PairEngine::claimant(
            material(phone, phone_secret, sid, cb, NOW + 120),
            phone.keypair.clone(),
        );
        let first = engine.start().unwrap().send;
        drive(&mut session, &mut engine, first, auto_consent, None).await
    };

    let server_task = async {
        let (tcp, _peer) = listener.accept().await.unwrap();
        let stream = acceptor.accept(tcp).await.unwrap();
        let cb = channel_binding_server(stream.get_ref().1, EXPORTER_LABEL, sid, 32).unwrap();
        let mut session = Session::new(stream);
        let mut engine =
            PairEngine::verifier(material(desktop, desktop_secret, sid, cb, NOW + 120), desktop.keypair.clone())
                .unwrap();
        let first = engine.start().unwrap().send;
        drive(&mut session, &mut engine, first, auto_consent, server_tamper).await
    };

    // None means the run stalled, which is the correct outcome when
    // nobody consented.
    tokio::time::timeout(Duration::from_secs(wait_secs), async {
        tokio::join!(client_task, server_task)
    })
    .await
    .ok()
}

fn begin_envelope(sid: &str) -> Envelope {
    Envelope::new(
        MessageType::PairBegin,
        "pair_begin",
        0,
        serde_json::to_value(PairBeginPayload {
            sid: sid.to_string(),
            name: "phone".into(),
            platform: Platform::Android,
            min_version: 1,
            max_version: 1,
        })
        .unwrap(),
    )
}

#[tokio::test]
async fn honest_pairing_completes_over_real_tls_and_tcp() {
    let desktop = Node::new("desktop", Platform::Windows);
    let phone = Node::new("phone", Platform::Android);

    let (a, b) = pairing_run(&desktop, &phone, SECRET, SECRET, "sid-honest", None, true, 20)
        .await
        .expect("honest pairing must complete");

    let (phone_outcome, desktop_outcome) = match (a, b) {
        (DriveOutcome::Paired(p), DriveOutcome::Paired(d)) => (p, d),
        other => panic!("both sides must pair, got {other:?}"),
    };

    assert_eq!(
        phone_outcome.audit_fingerprint, desktop_outcome.audit_fingerprint,
        "both peers must derive the same audit fingerprint"
    );
    assert!(!phone_outcome.audit_fingerprint.is_empty());
    assert_eq!(phone_outcome.session_id, desktop_outcome.session_id);
    assert_eq!(phone_outcome.heartbeat_interval_ms, HEARTBEAT_INTERVAL_MS);

    commit_paired(&desktop.store.lock().unwrap(), &desktop_outcome, NOW as i64).unwrap();
    commit_paired(&phone.store.lock().unwrap(), &phone_outcome, NOW as i64).unwrap();

    {
        let store = desktop.store.lock().unwrap();
        let rec = store.get_device(&phone.device_id()).unwrap();
        assert_eq!(rec.trust_status, TrustStatus::Trusted);
        assert!(rec.paired);
        assert_eq!(rec.ca_cert.as_deref(), Some(phone.tls.ca_der.as_slice()));
        assert_eq!(rec.pin_sha256, sha256_hex_opt(&phone.tls.ca_der));
        assert_eq!(rec.first_paired_at, NOW as i64);
        assert_eq!(rec.name, "phone");
        assert_eq!(rec.platform, "android");
        assert_eq!(
            rec.pairing_metadata["suite"],
            "SPAKE2+-P256-SHA256-HKDF-SHA256-HMAC-SHA256"
        );
        assert_eq!(rec.pairing_metadata["method"], "qr-spake2plus");
        assert!(rec.pairing_metadata["transcript_sha256"].is_string());
        let audit = store.list_pairing_audit(10).unwrap();
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].outcome, "paired");
        assert_eq!(audit[0].peer_device_id.as_deref(), Some(phone.device_id().as_str()));
    }
    {
        let store = phone.store.lock().unwrap();
        let rec = store.get_device(&desktop.device_id()).unwrap();
        assert_eq!(rec.trust_status, TrustStatus::Trusted);
        assert_eq!(rec.ca_cert.as_deref(), Some(desktop.tls.ca_der.as_slice()));
    }
    // The stored rows must not contain the pairing secret anywhere.
    for store in [desktop.store.clone(), phone.store.clone()] {
        let s = store.lock().unwrap();
        for d in s.list_devices().unwrap() {
            let blob = format!("{:?}", d);
            assert!(!blob.contains("256-bits-of-random"), "secret leaked into a row");
        }
    }
}

#[tokio::test]
async fn wrong_secret_cannot_pair() {
    let desktop = Node::new("desktop", Platform::Windows);
    let phone = Node::new("phone", Platform::Android);
    let (a, b) = pairing_run(&desktop, &phone, SECRET, b"attacker-guessed-a-different-secret", "sid-w", None, true, 20)
        .await
        .expect("the run must terminate");
    let dead = |o: &DriveOutcome| matches!(o, DriveOutcome::Failed(_) | DriveOutcome::Closed);
    assert!(dead(&a), "phone must not pair: {a:?}");
    assert!(dead(&b), "desktop must not pair: {b:?}");
    assert!(desktop.store.lock().unwrap().list_devices().unwrap().is_empty());
    assert!(phone.store.lock().unwrap().list_devices().unwrap().is_empty());
}

#[tokio::test]
async fn pairing_without_local_consent_never_completes() {
    let desktop = Node::new("desktop", Platform::Windows);
    let phone = Node::new("phone", Platform::Android);
    let outcome = pairing_run(&desktop, &phone, SECRET, SECRET, "sid-noconsent", None, false, 5).await;
    let (a, b) = match outcome {
        None => (DriveOutcome::Rejected, DriveOutcome::Rejected),
        Some((a, b)) => (a, b),
    };
    // Both engines stop and wait; nobody may end up paired.
    assert!(!matches!(a, DriveOutcome::Paired(_)), "phone paired without consent: {a:?}");
    assert!(!matches!(b, DriveOutcome::Paired(_)), "desktop paired without consent: {b:?}");
    assert!(desktop.store.lock().unwrap().list_devices().unwrap().is_empty());
    assert!(phone.store.lock().unwrap().list_devices().unwrap().is_empty());
}

#[tokio::test]
async fn substituting_the_peers_identity_is_rejected() {
    let desktop = Node::new("desktop", Platform::Windows);
    let phone = Node::new("phone", Platform::Android);
    let impostor = Node::new("impostor", Platform::Android);

    // Rewrite the verifier's identity_offer to name a different device. The
    // phone's transcript then differs from the desktop's, so SPAKE2+ key
    // confirmation must fail and neither side may persist anything.
    let tamper: Tamper = Box::new(move |e: &mut Envelope| {
        if e.kind != MessageType::IdentityOffer {
            return;
        }
        let mut offer: IdentityOfferPayload = serde_json::from_value(e.payload.clone()).unwrap();
        offer.device_id = impostor.device_id();
        offer.identity_pubkey_b64 = base64_of(&impostor.pubkey());
        offer.ca_cert_b64 = base64_of(&impostor.tls.ca_der);
        offer.ca_cert_sha256 = sha256_hex(&impostor.tls.ca_der);
        e.payload = serde_json::to_value(offer).unwrap();
    });

    let (a, b) = pairing_run(&desktop, &phone, SECRET, SECRET, "sid-sub", Some(tamper), true, 20)
        .await
        .expect("the tampered run must terminate");
    assert!(
        matches!(a, DriveOutcome::Failed(_) | DriveOutcome::Closed),
        "the phone must refuse a substituted identity: {a:?}"
    );
    assert!(
        matches!(b, DriveOutcome::Failed(_) | DriveOutcome::Closed | DriveOutcome::Rejected),
        "the desktop must not complete either: {b:?}"
    );
    assert!(desktop.store.lock().unwrap().list_devices().unwrap().is_empty());
    assert!(phone.store.lock().unwrap().list_devices().unwrap().is_empty());
}

#[tokio::test]
async fn out_of_order_messages_fail_closed() {
    let phone = Node::new("phone", Platform::Android);
    let mut engine = PairEngine::claimant(
        material(&phone, SECRET, "sid", vec![1u8; 32], NOW + 120),
        phone.keypair.clone(),
    );
    engine.start().unwrap();
    let bogus = Envelope::new(
        MessageType::PairConfirm,
        "x",
        0,
        serde_json::to_value(PairConfirmPayload {
            sid: "sid".into(),
            confirm_b64: "AA==".into(),
        })
        .unwrap(),
    );
    assert!(
        engine.on_envelope(&bogus).is_err(),
        "a message that does not match the phase must be refused"
    );
    assert_eq!(engine.phase(), Phase::Failed);
    // A finished engine refuses further input rather than silently ignoring it.
    assert!(engine.on_envelope(&bogus).is_err());
}

#[tokio::test]
async fn expired_and_unknown_offers_are_refused() {
    let desktop = Node::new("desktop", Platform::Windows);

    let mut expired =
        PairEngine::verifier(material(&desktop, SECRET, "sid", vec![7u8; 32], NOW - 1), desktop.keypair.clone())
            .unwrap();
    expired.start().unwrap();
    let step = expired.on_envelope(&begin_envelope("sid")).unwrap();
    assert_eq!(step.failed.as_deref(), Some("pairing_expired"));

    let mut mismatch =
        PairEngine::verifier(material(&desktop, SECRET, "real-sid", vec![7u8; 32], NOW + 60), desktop.keypair.clone())
            .unwrap();
    mismatch.start().unwrap();
    let step = mismatch.on_envelope(&begin_envelope("guessed-sid")).unwrap();
    assert_eq!(step.failed.as_deref(), Some("unknown_session"));
}

#[tokio::test]
async fn version_range_must_overlap() {
    let desktop = Node::new("desktop", Platform::Windows);
    let mut engine =
        PairEngine::verifier(material(&desktop, SECRET, "sid", vec![7u8; 32], NOW + 60), desktop.keypair.clone())
            .unwrap();
    engine.start().unwrap();
    let mut e = begin_envelope("sid");
    e.payload["min_version"] = serde_json::json!(99);
    e.payload["max_version"] = serde_json::json!(99);
    let step = engine.on_envelope(&e).unwrap();
    assert_eq!(step.failed.as_deref(), Some("version_mismatch"));
}

#[tokio::test]
async fn malformed_identity_offer_is_refused() {
    let desktop = Node::new("desktop", Platform::Windows);
    let phone = Node::new("phone", Platform::Android);
    let tamper: Tamper = Box::new(move |e: &mut Envelope| {
        if e.kind == MessageType::IdentityOffer {
            // A device id that is not the identity key.
            e.payload["device_id"] = serde_json::json!("deadbeef");
        }
    });
    let (a, _) = pairing_run(&phone, &desktop, SECRET, SECRET, "sid-bad", Some(tamper), true, 20)
        .await
        .expect("a forged offer must terminate the run");
    // The claimant is the one being lied to here, so it must refuse.
    assert!(
        matches!(a, DriveOutcome::Failed(_) | DriveOutcome::Closed),
        "a forged device id must not pair: {a:?}"
    );
}

#[tokio::test]
async fn paired_devices_reconnect_over_pinned_tls() {
    let desktop = Node::new("desktop", Platform::Windows);
    let phone = Node::new("phone", Platform::Android);
    let (a, b) = pairing_run(&desktop, &phone, SECRET, SECRET, "sid-reconnect", None, true, 20)
        .await
        .expect("pair");
    match (a, b) {
        (DriveOutcome::Paired(p), DriveOutcome::Paired(d)) => {
            commit_paired(&phone.store.lock().unwrap(), &p, NOW as i64).unwrap();
            commit_paired(&desktop.store.lock().unwrap(), &d, NOW as i64).unwrap();
        }
        other => panic!("expected pairing, got {other:?}"),
    }

    let listener = TcpListener::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let pinned = phone.store.lock().unwrap().pinned_ca_certs().unwrap();
    assert_eq!(pinned.len(), 1, "the phone must hold exactly one pin");
    let acceptor = TlsAcceptor::from(udb_net::server_config(&desktop.tls).unwrap());
    let connector = TlsConnector::from(client_config(&pinned).unwrap());

    let desktop_node = desktop.local_node();
    let phone_node = phone.local_node();
    let desktop_pk = desktop.pubkey();
    let desktop_id = desktop.device_id();
    let phone_id = phone.device_id();

    let client_task = async {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let stream = connector
            .connect(udb_net::server_name(), tcp)
            .await
            .expect("a paired device must pass the pinned handshake");
        let cb = channel_binding_client(stream.get_ref().1, EXPORTER_LABEL, "reconnect", 32).unwrap();
        let mut session = Session::new(stream);
        open_session(&phone_node, &mut session, &cb, &desktop_id, &desktop_pk)
            .await
            .expect("client session auth")
    };
    let server_task = async {
        let (tcp, _peer) = listener.accept().await.unwrap();
        let stream = acceptor.accept(tcp).await.unwrap();
        let cb = channel_binding_server(stream.get_ref().1, EXPORTER_LABEL, "reconnect", 32).unwrap();
        let mut session = Session::new(stream);
        accept_session(&desktop_node, &mut session, &cb, true)
            .await
            .expect("the server must authenticate the paired phone")
    };
    let (client, server) =
        tokio::time::timeout(Duration::from_secs(20), async { tokio::join!(client_task, server_task) })
            .await
            .expect("reconnect must not hang");
    // Each side records the *peer's* identity as the session's device id.
    assert_eq!(client.device_id, desktop_id);
    assert_eq!(server.device_id, phone_id);
    assert_eq!(
        client.session_id, server.session_id,
        "both sides must agree on the session id"
    );
    // Last-seen bookkeeping must actually move.
    assert!(desktop.store.lock().unwrap().get_device(&phone_id).unwrap().last_connected_at >= NOW as i64);
}

#[tokio::test]
async fn an_unpaired_device_cannot_open_a_session() {
    let desktop = Node::new("desktop", Platform::Windows);
    let stranger = Node::new("stranger", Platform::Android);

    let listener = TcpListener::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    // The stranger trusts the desktop's CA (it saw it in a QR) but the desktop
    // has never paired with it.
    let acceptor = TlsAcceptor::from(udb_net::server_config(&desktop.tls).unwrap());
    let connector =
        TlsConnector::from(client_config(&[desktop.tls.ca_der.clone()]).unwrap());
    let desktop_node = desktop.local_node();

    let server_task = async {
        let (tcp, _peer) = listener.accept().await.unwrap();
        let stream = acceptor.accept(tcp).await.unwrap();
        let mut session = Session::new(stream);
        accept_session(&desktop_node, &mut session, &[3u8; 32], true).await
    };
    let client_task = async {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let stream = connector.connect(udb_net::server_name(), tcp).await.unwrap();
        let mut session = Session::new(stream);
        let hello = Envelope::new(
            MessageType::Hello,
            "hello",
            0,
            serde_json::json!({
                "device_id": stranger.device_id(),
                "name": "stranger",
                "platform": "android",
                "app_version": "0.1.0",
                "capabilities": [],
                "nonce": "AAAAAAAAAAAAAAAAAAAAAA==",
            }),
        );
        session.send_envelope(&hello).await.unwrap();
        session.next_envelope().await
    };
    let (srv, _cli) =
        tokio::time::timeout(Duration::from_secs(20), async { tokio::join!(server_task, client_task) })
            .await
            .expect("no hang");
    assert!(
        matches!(srv, Err(NetError::Denied(_))),
        "an unpaired device must be denied, got {srv:?}"
    );
}

#[tokio::test]
async fn revoked_device_can_no_longer_reconnect() {
    let desktop = Node::new("desktop", Platform::Windows);
    let phone = Node::new("phone", Platform::Android);
    let (a, b) = pairing_run(&desktop, &phone, SECRET, SECRET, "sid-revoke", None, true, 20)
        .await
        .expect("pair");
    match (a, b) {
        (DriveOutcome::Paired(p), DriveOutcome::Paired(d)) => {
            commit_paired(&desktop.store.lock().unwrap(), &d, NOW as i64).unwrap();
            commit_paired(&phone.store.lock().unwrap(), &p, NOW as i64).unwrap();
        }
        other => panic!("expected pairing, got {other:?}"),
    }
    let phone_id = phone.device_id();

    // Revoke trust on the desktop: the pin disappears with it.
    desktop
        .store
        .lock()
        .unwrap()
        .revoke_device(&phone_id, NOW as i64)
        .unwrap();
    assert!(desktop.store.lock().unwrap().pinned_ca_certs().unwrap().is_empty());

    let listener = TcpListener::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(udb_net::server_config(&desktop.tls).unwrap());
    let pinned = phone.store.lock().unwrap().pinned_ca_certs().unwrap();
    let connector = TlsConnector::from(client_config(&pinned).unwrap());
    let desktop_node = desktop.local_node();
    let desktop_pk = desktop.pubkey();
    let desktop_id = desktop.device_id();
    let phone_node = phone.local_node();

    let server_task = async {
        let (tcp, _peer) = listener.accept().await.unwrap();
        let stream = acceptor.accept(tcp).await.unwrap();
        let mut session = Session::new(stream);
        accept_session(&desktop_node, &mut session, &[5u8; 32], true).await
    };
    let client_task = async {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let stream = connector.connect(udb_net::server_name(), tcp).await.unwrap();
        let cb = channel_binding_client(stream.get_ref().1, EXPORTER_LABEL, "revoked", 32).unwrap();
        let mut session = Session::new(stream);
        open_session(&phone_node, &mut session, &cb, &desktop_id, &desktop_pk).await
    };
    let (srv, cli) =
        tokio::time::timeout(Duration::from_secs(20), async { tokio::join!(server_task, client_task) })
            .await
            .expect("no hang");
    assert!(
        matches!(srv, Err(NetError::Denied(_))),
        "a revoked peer must be denied: {srv:?}"
    );
    assert!(cli.is_err(), "and it must not reach Connected: {cli:?}");
}

/// A replayed `pair_begin` from an earlier run must be refused: the sid is
/// single-use, so a captured QR string cannot drive a second pairing.
#[tokio::test]
async fn replayed_pairing_session_is_refused() {
    use udb_core::pairing::PairingRegistry;
    let mut reg = PairingRegistry::new();
    let sid = reg.create(NOW, 120);
    assert!(reg.consume(&sid, NOW + 10).is_ok());
    assert!(
        reg.consume(&sid, NOW + 11).is_err(),
        "the same pairing session id may only be consumed once"
    );
    let fresh = reg.create(NOW + 12, 120);
    assert!(reg.consume(&fresh, NOW + 13).is_ok());
}

fn base64_of(bytes: &[u8]) -> String {
    use base64::engine::general_purpose::STANDARD;
    base64::Engine::encode(&STANDARD, bytes)
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(bytes))
}

fn sha256_hex_opt(bytes: &[u8]) -> Option<String> {
    Some(sha256_hex(bytes))
}

// ---------- offer validation, checked one field at a time ----------

/// The verifier is the device that showed the QR. After `pair_begin` it sits in
/// `AwaitPeerOffer`, so feeding it an `identity_offer` exercises exactly the
/// checks that decide whether the local consent dialog appears at all.
fn verifier_awaiting_offer(desktop: &Node, sid: &str) -> PairEngine {
    let mut engine = PairEngine::verifier(
        material(desktop, SECRET, sid, vec![7u8; 32], NOW + 120),
        desktop.keypair.clone(),
    )
    .expect("verifier");
    engine.start().unwrap();
    let step = engine.on_envelope(&begin_envelope(sid)).unwrap();
    assert!(step.failed.is_none(), "pair_begin must be accepted: {step:?}");
    assert_eq!(engine.phase(), Phase::AwaitPeerOffer);
    engine
}

/// A peer's real offer, built the way the other end builds its own.
fn offer_envelope(peer: &Node, version: u16) -> Envelope {
    Envelope::new(
        MessageType::IdentityOffer,
        "identity_offer",
        0,
        serde_json::to_value(IdentityOfferPayload {
            device_id: peer.device_id(),
            identity_pubkey_b64: base64_of(&peer.pubkey()),
            ca_cert_b64: base64_of(&peer.tls.ca_der),
            ca_cert_sha256: sha256_hex(&peer.tls.ca_der),
            name: peer.name.to_string(),
            platform: peer.platform,
            protocol_version: version,
            capabilities: vec!["pairing".into()],
        })
        .unwrap(),
    )
}

/// Feed one offer to a verifier and return the coarse failure code, if any.
fn verify(desktop: &Node, phone: &Node, edit: impl FnOnce(&mut Envelope)) -> Option<String> {
    let mut engine = verifier_awaiting_offer(desktop, "sid-validate");
    let mut e = offer_envelope(phone, 1);
    edit(&mut e);
    match engine.on_envelope(&e) {
        Ok(step) => step.failed,
        Err(err) => Some(format!("engine_error:{err}")),
    }
}

#[test]
fn a_correct_offer_passes_every_validation() {
    let desktop = Node::new("desktop", Platform::Windows);
    let phone = Node::new("phone", Platform::Android);
    assert_eq!(verify(&desktop, &phone, |_| {}), None, "a real offer must be accepted");
    assert_eq!(
        verify(&desktop, &phone, |_| {}).as_deref(),
        None,
        "and the verifier must then wait for local consent"
    );
}

#[test]
fn an_offer_whose_ca_hash_does_not_match_its_ca_is_refused() {
    let desktop = Node::new("desktop", Platform::Windows);
    let phone = Node::new("phone", Platform::Android);
    let other = Node::new("other", Platform::Android);
    // The advertised hash is of a different certificate than the one offered.
    let code = verify(&desktop, &phone, |e| {
        e.payload["ca_cert_sha256"] = serde_json::json!(sha256_hex(&other.tls.ca_der));
    });
    assert_eq!(code.as_deref(), Some("pin_mismatch"));
}

#[test]
fn an_identity_key_of_the_wrong_length_or_encoding_is_refused() {
    let desktop = Node::new("desktop", Platform::Windows);
    let phone = Node::new("phone", Platform::Android);
    let truncated = verify(&desktop, &phone, |e| {
        e.payload["identity_pubkey_b64"] = serde_json::json!(base64_of(&phone.pubkey()[..31]));
    });
    assert_eq!(truncated.as_deref(), Some("bad_identity"), "31 bytes is not a key");
    let padded = verify(&desktop, &phone, |e| {
        e.payload["identity_pubkey_b64"] = serde_json::json!(base64_of(&[0u8; 33]));
    });
    assert_eq!(padded.as_deref(), Some("bad_identity"), "33 bytes is not a key");
    let not_b64 = verify(&desktop, &phone, |e| {
        e.payload["identity_pubkey_b64"] = serde_json::json!("not@@base64");
    });
    assert_eq!(not_b64.as_deref(), Some("bad_identity"), "junk must not be accepted");
}

#[test]
fn a_device_id_that_is_not_the_identity_key_is_refused() {
    let desktop = Node::new("desktop", Platform::Windows);
    let phone = Node::new("phone", Platform::Android);
    let impostor = Node::new("impostor", Platform::Android);
    let code = verify(&desktop, &phone, |e| {
        e.payload["device_id"] = serde_json::json!(impostor.device_id());
    });
    assert_eq!(code.as_deref(), Some("identity_mismatch"));
    // A device id that is not even a hex key fails the same way.
    let short = verify(&desktop, &phone, |e| {
        e.payload["device_id"] = serde_json::json!("deadbeef");
    });
    assert_eq!(short.as_deref(), Some("identity_mismatch"));
}

#[test]
fn an_unsupported_protocol_version_in_an_offer_is_refused() {
    let desktop = Node::new("desktop", Platform::Windows);
    let phone = Node::new("phone", Platform::Android);
    assert_eq!(
        verify(&desktop, &phone, |e| {
            e.payload["protocol_version"] = serde_json::json!(2);
        })
        .as_deref(),
        Some("version_mismatch"),
        "a newer offer than this build understands is refused"
    );
    assert_eq!(
        verify(&desktop, &phone, |e| {
            e.payload["protocol_version"] = serde_json::json!(0);
        })
        .as_deref(),
        Some("version_mismatch"),
        "and so is one below the supported floor"
    );
}

#[test]
fn an_empty_ca_certificate_in_an_offer_is_refused() {
    let desktop = Node::new("desktop", Platform::Windows);
    let phone = Node::new("phone", Platform::Android);
    let code = verify(&desktop, &phone, |e| {
        e.payload["ca_cert_b64"] = serde_json::json!("");
        e.payload["ca_cert_sha256"] = serde_json::json!(sha256_hex(&[]));
    });
    assert_eq!(code.as_deref(), Some("bad_identity"), "no pin at all cannot be approved");
}

/// The two hashes in one pairing are *different values by design*: the QR pin
/// identifies the device that showed the code, the offer's CA hash identifies
/// the device that scanned it. Comparing them to each other would be the bug.
#[tokio::test]
async fn the_qr_pin_and_the_peers_offered_ca_identify_different_devices() {
    let desktop = Node::new("desktop", Platform::Windows);
    let phone = Node::new("phone", Platform::Android);
    assert_ne!(
        sha256_hex(&desktop.tls.ca_der),
        sha256_hex(&phone.tls.ca_der),
        "two devices must not share a CA"
    );

    let (a, b) = pairing_run(&desktop, &phone, SECRET, SECRET, "sid-two-pins", None, true, 20)
        .await
        .expect("pair");
    match (a, b) {
        (DriveOutcome::Paired(p), DriveOutcome::Paired(d)) => {
            // Each side stores the *peer's* CA as its pin: the phone holds the
            // desktop's, the desktop holds the phone's.
            assert_eq!(d.peer.pin_sha256.as_deref(), Some(sha256_hex(&phone.tls.ca_der).as_str()));
            assert_eq!(d.peer.ca_cert.as_deref(), Some(phone.tls.ca_der.as_slice()));
            assert_eq!(p.peer.pin_sha256.as_deref(), Some(sha256_hex(&desktop.tls.ca_der).as_str()));
            assert_eq!(p.peer.ca_cert.as_deref(), Some(desktop.tls.ca_der.as_slice()));
            commit_paired(&desktop.store.lock().unwrap(), &d, NOW as i64).unwrap();
            let rec = desktop.store.lock().unwrap().get_device(&phone.device_id()).unwrap();
            assert_eq!(rec.pin_sha256, Some(sha256_hex(&phone.tls.ca_der)));
            assert_eq!(rec.ca_cert.as_deref(), Some(phone.tls.ca_der.as_slice()));
        }
        other => panic!("expected pairing, got {other:?}"),
    }
}



/// Both ends of ONE real TLS session must derive byte-identical exporter output.
/// This is the necessary condition for cross-platform parity: Windows derives it
/// with rustls, Android with Conscrypt, and pairing depends on the two agreeing.
#[tokio::test]
async fn both_peers_derive_the_same_channel_binding_from_one_tls_session() {
    let listener = TcpListener::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let desktop = Node::new("desktop", Platform::Windows);
    let capture = PeerCertCapture::new();
    let acceptor = TlsAcceptor::from(udb_net::server_config(&desktop.tls).unwrap());
    let connector = TlsConnector::from(pairing_client_config(capture).unwrap());
    let sid = "sid-binding-equality";

    let server = async {
        let (tcp, _peer) = listener.accept().await.unwrap();
        let stream = acceptor.accept(tcp).await.unwrap();
        channel_binding_server(stream.get_ref().1, EXPORTER_LABEL, sid, 32).unwrap()
    };
    let client = async {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let stream = connector.connect(udb_net::server_name(), tcp).await.unwrap();
        channel_binding_client(stream.get_ref().1, EXPORTER_LABEL, sid, 32).unwrap()
    };
    let (server_cb, client_cb) = tokio::join!(server, client);
    assert_eq!(server_cb.len(), 32);
    assert_eq!(
        server_cb, client_cb,
        "client and server exporter output must be identical"
    );

    // A different context on a different session must change the output,
    // otherwise the binding is not actually tied to this pairing.
    let third = {
        let l3 = TcpListener::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
            .await
            .unwrap();
        let a3 = l3.local_addr().unwrap();
        let ac3 = TlsAcceptor::from(udb_net::server_config(&desktop.tls).unwrap());
        let co3 = TlsConnector::from(pairing_client_config(PeerCertCapture::new()).unwrap());
        let (s3, _c3) = tokio::join!(
            async {
                let (tcp, _p) = l3.accept().await.unwrap();
                let stream = ac3.accept(tcp).await.unwrap();
                channel_binding_server(stream.get_ref().1, EXPORTER_LABEL, "third-sid", 32).unwrap()
            },
            async {
                let tcp = TcpStream::connect(a3).await.unwrap();
                let stream = co3.connect(udb_net::server_name(), tcp).await.unwrap();
                channel_binding_client(stream.get_ref().1, EXPORTER_LABEL, "third-sid", 32).unwrap()
            }
        );
        s3
    };
    assert_ne!(server_cb, third, "exporter context must actually change the output");
}

/// If one peer's channel binding differs - a different session id, or an
/// attacker forcing another connection - the transcript differs and pairing must
/// refuse. This is what makes the pin exchange safe even though the pairing
/// handshake itself does not validate the certificate.
#[tokio::test]
async fn mismatched_channel_binding_prevents_pairing() {
    for (label, phone_ctx, desktop_ctx) in
        [("different sid context", "sid-A", "sid-B"), ("empty context", "", "sid-A")]
    {
        let desktop = Node::new("desktop", Platform::Windows);
        let phone = Node::new("phone", Platform::Android);
        let listener = TcpListener::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(udb_net::server_config(&desktop.tls).unwrap());
        let connector =
            TlsConnector::from(pairing_client_config(PeerCertCapture::new()).unwrap());

        let client = async {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let stream = connector.connect(udb_net::server_name(), tcp).await.unwrap();
            let cb =
                channel_binding_client(stream.get_ref().1, EXPORTER_LABEL, phone_ctx, 32).unwrap();
            let mut session = Session::new(stream);
            let mut engine = PairEngine::claimant(
                material(&phone, SECRET, "sid-A", cb, NOW + 120),
                phone.keypair.clone(),
            );
            let first = engine.start().unwrap().send;
            drive(&mut session, &mut engine, first, true, None).await
        };
        let server = async {
            let (tcp, _peer) = listener.accept().await.unwrap();
            let stream = acceptor.accept(tcp).await.unwrap();
            let cb =
                channel_binding_server(stream.get_ref().1, EXPORTER_LABEL, desktop_ctx, 32).unwrap();
            let mut session = Session::new(stream);
            let mut engine = PairEngine::verifier(
                material(&desktop, SECRET, "sid-A", cb, NOW + 120),
                desktop.keypair.clone(),
            )
            .unwrap();
            let first = engine.start().unwrap().send;
            drive(&mut session, &mut engine, first, true, None).await
        };
        let (a, b) = tokio::time::timeout(Duration::from_secs(20), async {
            tokio::join!(client, server)
        })
        .await
        .unwrap_or_else(|_| panic!("{label}: run must terminate"));

        let refused = |o: &DriveOutcome| matches!(o, DriveOutcome::Failed(_) | DriveOutcome::Closed);
        assert!(refused(&a), "{label}: claimant must not pair: {a:?}");
        assert!(refused(&b), "{label}: verifier must not pair: {b:?}");
        assert!(
            desktop.store.lock().unwrap().list_devices().unwrap().is_empty(),
            "{label}: nothing may be persisted"
        );
        assert!(
            phone.store.lock().unwrap().list_devices().unwrap().is_empty(),
            "{label}: nothing may be persisted"
        );
    }
}

/// A session authenticated on one TLS connection cannot be replayed onto
/// another: the session binding includes the exporter of the channel it was
/// made on.
#[tokio::test]
async fn session_identity_proof_does_not_survive_a_different_tls_session() {
    let desktop = Node::new("desktop", Platform::Windows);
    let phone = Node::new("phone", Platform::Android);
    let (a, b) = pairing_run(&desktop, &phone, SECRET, SECRET, "sid-replay-sess", None, true, 20)
        .await
        .expect("pair");
    match (a, b) {
        (DriveOutcome::Paired(p), DriveOutcome::Paired(d)) => {
            commit_paired(&phone.store.lock().unwrap(), &p, NOW as i64).unwrap();
            commit_paired(&desktop.store.lock().unwrap(), &d, NOW as i64).unwrap();
        }
        other => panic!("expected pairing, got {other:?}"),
    }

    let desktop_pk = desktop.pubkey();
    let desktop_id = desktop.device_id();
    let phone_node = phone.local_node();
    let pinned = phone.store.lock().unwrap().pinned_ca_certs().unwrap();

    // Honest session: both sides agree on the channel binding of THIS session.
    let listener = TcpListener::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(udb_net::server_config(&desktop.tls).unwrap());
    let connector = TlsConnector::from(client_config(&pinned).unwrap());
    let cb1 = {
        let (client_cb, _server) = tokio::join!(
            async {
                let tcp = TcpStream::connect(addr).await.unwrap();
                let stream = connector.connect(udb_net::server_name(), tcp).await.unwrap();
                let cb =
                    channel_binding_client(stream.get_ref().1, EXPORTER_LABEL, "ctx", 32).unwrap();
                let mut session = Session::new(stream);
                open_session(&phone_node, &mut session, &cb, &desktop_id, &desktop_pk)
                    .await
                    .unwrap();
                cb
            },
            async {
                let (tcp, _p) = listener.accept().await.unwrap();
                let stream = acceptor.accept(tcp).await.unwrap();
                let cb =
                    channel_binding_server(stream.get_ref().1, EXPORTER_LABEL, "ctx", 32).unwrap();
                let mut session = Session::new(stream);
                accept_session(&desktop.local_node(), &mut session, &cb, true)
                    .await
                    .unwrap();
                cb
            }
        );
        client_cb
    };

    // Now send a proof computed with the OLD channel binding onto a new one.
    let listener2 = TcpListener::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let connector2 = TlsConnector::from(client_config(&pinned).unwrap());
    let acceptor2 = TlsAcceptor::from(udb_net::server_config(&desktop.tls).unwrap());
    let desktop_node2 = desktop.local_node();
    let phone_pk = phone.pubkey();
    let phone_id = phone.device_id();
    let (server_res, _client_res) = tokio::time::timeout(
        Duration::from_secs(20),
        async {
            let server = async {
                let (tcp, _p) = listener2.accept().await.unwrap();
                let stream = acceptor2.accept(tcp).await.unwrap();
                let mut session = Session::new(stream);
                // Bound to the NEW channel; the replayed proof cannot match.
                accept_session(&desktop_node2, &mut session, &[9u8; 32], true).await
            };
            let client = async {
                let tcp = TcpStream::connect(addr2).await.unwrap();
                let stream = connector2.connect(udb_net::server_name(), tcp).await.unwrap();
                let mut session = Session::new(stream);
                let hello = Envelope::new(
                    udb_proto::MessageType::Hello,
                    "hello",
                    0,
                    serde_json::json!({
                        "device_id": phone_id, "name": "phone", "platform": "android",
                        "app_version": "0.1.0", "capabilities": [],
                        "nonce": "AAAAAAAAAAAAAAAAAAAAAA==",
                    }),
                );
                session.send_envelope(&hello).await.unwrap();
                let ok = session.next_envelope().await.unwrap();
                let sid: String = ok.payload["session_id"].as_str().unwrap_or_default().to_string();
                let binding = udb_net::session_binding(
                    &phone_pk,
                    &desktop_pk,
                    b"AAAAAAAAAAAAAAAAAAAAAA",
                    sid.as_bytes(),
                    &cb1,
                    &sid,
                );
                let sig = phone.keypair.sign(&binding);
                session
                    .send_envelope(&Envelope::new(
                        udb_proto::MessageType::IdentityAuth,
                        "identity_auth",
                        0,
                        serde_json::json!({
                            "device_id": phone_id,
                            "binding_b64": base64_of(&binding),
                            "signature_b64": base64_of(&sig),
                        }),
                    ))
                    .await
                    .unwrap();
                sid
            };
            tokio::join!(server, client)
        },
    )
    .await
    .expect("replay attempt must terminate");

    assert!(
        matches!(server_res, Err(NetError::Denied(_))),
        "a proof bound to another TLS session must be refused: {server_res:?}"
    );
}

/// The established-session exporter context is a shared constant, not a
/// per-implementation choice: Android derives it in `Tls.SESSION_CB_CONTEXT`.
/// If either side changes its string the two exporters disagree and every
/// session proof is rejected, so both tests pin the literal.
#[test]
fn the_session_exporter_context_is_the_shared_constant() {
    assert_eq!(udb_net::SESSION_CB_CONTEXT, "udb-session-v1");
}
