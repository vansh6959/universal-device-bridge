//! Endpoint integration tests. These drive the real runtime glue on this
//! machine: real mDNS advertise + browse, real TCP + TLS, the production
//! `PairEngine` over both roles, and real heartbeat-backed session state.
//!
//! Discovery is genuinely exercised via the `mdns_sd` stack. On Windows the
//! browser and the advertiser are separate daemons in the same process, and the
//! advertisement is registered with `enable_addr_auto` so it carries this host's
//! interface addresses; without addresses a peer cannot resolve it (the reason
//! the endpoint registers directly instead of via `Discovery::advertise`).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use tokio::net::TcpStream;
use tokio::time::sleep;
use udb_core::identity::KeyPair;
use udb_core::store::Store;
use udb_net::{
    channel_binding_client, pairing_client_config, parse_qr_at, percent_decode, percent_encode,
    send_transfer, DeviceState, Endpoint, Inbound, LocalMaterial, LocalNode, PairEngine,
    PeerCertCapture, QrOffer, RuntimeEvent, Session, TlsIdentity, TransferRequest, EXPORTER_LABEL,
    HEARTBEAT_INTERVAL_MS, HEARTBEAT_TIMEOUT_MS,
};
use udb_proto::messages::Platform;
use udb_proto::{Chunk, Envelope, FrameKind, MessageType};

struct Node {
    ep: Arc<Endpoint>,
    device_id: String,
    store: Arc<Mutex<Store>>,
    /// Kept so a test can act as a raw claimant against another node's real
    /// endpoint: pairing needs the keypair and the CA to offer.
    keypair: Arc<KeyPair>,
    ca_der: Vec<u8>,
    /// What this node says it can do, on its own authenticated session. A test
    /// that gates on a capability needs two of these to compare, and the raw
    /// claimant helper needs to send the node's rather than a hardcoded list.
    capabilities: Vec<String>,
}

impl Node {
    fn new_with(name: &str, platform: Platform, host: &str, caps: &[&str]) -> Node {
        let keypair = Arc::new(KeyPair::generate());
        let tls = TlsIdentity::generate().expect("tls identity");
        let store = Arc::new(Mutex::new(Store::in_memory().expect("store")));
        let capabilities: Vec<String> = caps.iter().map(|c| c.to_string()).collect();
        let node = LocalNode {
            name: name.to_string(),
            platform,
            keypair: keypair.clone(),
            ca_cert_der: tls.ca_der.clone(),
            capabilities: capabilities.clone(),
            store: store.clone(),
        };
        // port 0 lets the OS assign, so two endpoints coexist on one machine.
        let ca_der = tls.ca_der.clone();
        let ep = Endpoint::new(node, tls, host.to_string(), 0).expect("endpoint");
        let device_id = hex::encode(keypair.public_key());
        Node {
            ep,
            device_id,
            store,
            keypair,
            ca_der,
            capabilities,
        }
    }

    /// A node that advertises only `pairing`, which is every test that came before
    /// the clipboard milestone and every one that does not care about gating.
    async fn started(name: &str, platform: Platform, host: &str) -> Node {
        Self::started_with(name, platform, host, &["pairing"]).await
    }

    async fn started_with(name: &str, platform: Platform, host: &str, caps: &[&str]) -> Node {
        let n = Node::new_with(name, platform, host, caps);
        n.ep.start().await.expect("start");
        n
    }

    fn state_of(&self, device_id: &str) -> Option<DeviceState> {
        self.ep
            .list_devices()
            .into_iter()
            .find(|d| d.device_id == device_id)
            .map(|d| d.state)
    }
}

async fn wait_until<F: FnMut() -> bool>(mut cond: F, secs: u64) -> bool {
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        if cond() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        sleep(Duration::from_millis(50)).await;
    }
}

/// Poll `approve_current_pairing` until this endpoint actually has a pending
/// pairing to approve, proving the UI approval is what unblocks the run.
async fn approve_when_pending(ep: &Arc<Endpoint>) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if ep.approve_current_pairing().is_ok() {
            return;
        }
        sleep(Duration::from_millis(25)).await;
    }
    panic!("no pending pairing became available to approve");
}

async fn pair_to_connected(desktop: &Node, phone: &Node, qr: &str) {
    let phone_ep = phone.ep.clone();
    let qr_owned = qr.to_string();
    let claimant = tokio::spawn(async move { phone_ep.pair_with_qr(&qr_owned).await });

    let d = desktop.ep.clone();
    let p = phone.ep.clone();
    let ad = tokio::spawn(async move { approve_when_pending(&d).await });
    let ap = tokio::spawn(async move { approve_when_pending(&p).await });
    ad.await.unwrap();
    ap.await.unwrap();
    claimant
        .await
        .expect("claimant task")
        .expect("pairing over the QR endpoint must succeed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_endpoints_pair_over_real_network_and_reach_connected() {
    let desktop = Node::started("desktop", Platform::Windows, "127.0.0.1").await;
    let phone = Node::started("phone", Platform::Android, "127.0.0.1").await;

    let offer = desktop.ep.start_pairing_offer(120).expect("offer");
    assert_eq!(offer.device_id, desktop.device_id);
    assert_eq!(offer.platform, "windows");
    assert_eq!(offer.port, desktop.ep.bound_addr().unwrap().port());

    pair_to_connected(&desktop, &phone, &offer.qr_text).await;

    // Both sides reach Connected only because a live, authenticated session now
    // exists for the peer on each.
    let d_ok = wait_until(
        || desktop.state_of(&phone.device_id) == Some(DeviceState::Connected),
        10,
    )
    .await;
    let p_ok = wait_until(
        || phone.state_of(&desktop.device_id) == Some(DeviceState::Connected),
        10,
    )
    .await;
    assert!(
        d_ok,
        "desktop must show the phone Connected; got {:?}",
        desktop.state_of(&phone.device_id)
    );
    assert!(
        p_ok,
        "phone must show the desktop Connected; got {:?}",
        phone.state_of(&desktop.device_id)
    );

    // Disconnect one side; the other must leave Connected within the heartbeat
    // window (well before the full timeout, since a clean `disconnect` frame is
    // sent). We assert within the timeout as the spec's ceiling.
    desktop.ep.disconnect(&phone.device_id);
    let dropped = wait_until(
        || phone.state_of(&desktop.device_id) != Some(DeviceState::Connected),
        HEARTBEAT_TIMEOUT_MS / 1000 + 5,
    )
    .await;
    assert!(
        dropped,
        "phone must stop showing the desktop as Connected after disconnect"
    );

    // Revocation drops the pin, so no reconnect is possible; assert the trust
    // invariant from the endpoint's own view.
    desktop.ep.revoke(&phone.device_id).expect("revoke");
    assert_eq!(
        desktop.state_of(&phone.device_id),
        Some(DeviceState::Unpaired)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn discovery_alone_never_produces_connected() {
    let desktop = Node::started("desk2", Platform::Windows, "127.0.0.1").await;
    let phone = Node::started("phone2", Platform::Android, "127.0.0.1").await;

    // Each must observe the other over the real mDNS stack, and be at most
    // Available: no session, no pairing, therefore never Connected.
    let seen = wait_until(
        || {
            matches!(
                phone.state_of(&desktop.device_id),
                Some(DeviceState::Available)
            )
        },
        20,
    )
    .await;
    assert!(
        seen,
        "genuine mDNS should surface the peer as Available; phone saw {:?}",
        phone.state_of(&desktop.device_id)
    );
    assert_ne!(
        phone.state_of(&desktop.device_id),
        Some(DeviceState::Connected)
    );
    assert_ne!(
        desktop.state_of(&phone.device_id),
        Some(DeviceState::Connected)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replayed_qr_offer_is_refused() {
    let desktop = Node::started("desk3", Platform::Windows, "127.0.0.1").await;
    let phone = Node::started("phone3", Platform::Android, "127.0.0.1").await;

    let offer = desktop.ep.start_pairing_offer(120).expect("offer");
    pair_to_connected(&desktop, &phone, &offer.qr_text).await;

    // The offer was consumed by the first pairing. A fresh, never-paired device
    // replaying the captured QR string must be refused: the verifier no longer
    // holds that one-time session.
    let stranger = Node::started("stranger", Platform::Android, "127.0.0.1").await;
    let replay = stranger.ep.pair_with_qr(&offer.qr_text).await;
    assert!(
        replay.is_err(),
        "a replayed QR offer must be refused, got {:?}",
        replay.map(|_| "paired")
    );
}

/// The QR format is a cross-platform contract: `apps/android/.../PairQr.kt`
/// asserts the same vector file. A change here that the Kotlin side cannot parse
/// breaks pairing between the two apps, so the vectors are the arbiter.
#[test]
fn shared_qr_vectors_parse_and_reject() {
    let raw = include_str!("../../../protocol/vectors/qr.json");
    let doc: serde_json::Value = serde_json::from_str(raw).unwrap();

    for v in doc["valid"].as_array().unwrap() {
        let now = v["now"].as_u64().unwrap_or(1_700_000_000);
        let parsed = parse_qr_at(v["text"].as_str().unwrap(), now)
            .unwrap_or_else(|e| panic!("{} must parse: {e}", v["name"]));
        let e = &v["expect"];
        assert_eq!(parsed.sid, e["sid"].as_str().unwrap(), "{} sid", v["name"]);
        assert_eq!(
            b64url(&parsed.secret),
            e["secret_b64"].as_str().unwrap(),
            "{} secret bytes",
            v["name"]
        );
        assert_eq!(
            parsed.host,
            e["host"].as_str().unwrap(),
            "{} host",
            v["name"]
        );
        assert_eq!(
            parsed.port,
            e["port"].as_u64().unwrap() as u16,
            "{} port",
            v["name"]
        );
        assert_eq!(
            parsed.device_id,
            e["device_id"].as_str().unwrap(),
            "{} device id",
            v["name"]
        );
        assert_eq!(
            parsed.pin_sha256,
            e["pin_sha256"].as_str().unwrap(),
            "{} pin",
            v["name"]
        );
        assert_eq!(
            parsed.expires_at,
            e["expires_at"].as_u64().unwrap(),
            "{} expiry",
            v["name"]
        );
    }

    for v in doc["invalid"].as_array().unwrap() {
        let now = v["now"].as_u64().unwrap_or(1_700_000_000);
        assert!(
            parse_qr_at(v["text"].as_str().unwrap(), now).is_err(),
            "{} must be rejected",
            v["name"]
        );
    }
}

/// Percent-encoding of a device name must be identical on both platforms, since
/// the name is shown on the approval screen and comes from user-editable text.
#[test]
fn percent_encoding_matches_the_kotlin_rule() {
    assert_eq!(percent_encode("Living Room PC"), "Living%20Room%20PC");
    assert_eq!(percent_encode("a-b.c_d~e"), "a-b.c_d~e");
    assert_eq!(percent_encode("Rajesh's Phone"), "Rajesh%27s%20Phone");
    assert_eq!(
        percent_encode("桌面上的电脑"),
        "%E6%A1%8C%E9%9D%A2%E4%B8%8A%E7%9A%84%E7%94%B5%E8%84%91"
    );
    assert_eq!(percent_encode("100%"), "100%25");
    assert_eq!(
        percent_decode("Living%20Room%20PC").unwrap(),
        "Living Room PC"
    );
    assert_eq!(percent_decode("plain").unwrap(), "plain");
    // Stray or truncated escapes are refused, not guessed.
    assert!(percent_decode("bad%zz").is_none());
    assert!(percent_decode("trailing%2").is_none());
    assert!(percent_decode("plus+sign").is_none());
    for name in ["Desktop", "A B C", "桌面上的电脑", "100% sure", "it's here"] {
        assert_eq!(percent_decode(&percent_encode(name)).unwrap(), name);
    }
}

/// An offer the desktop actually emits must parse back, and a closed window must
/// be refused using this device's clock rather than the sender's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn emitted_offer_roundtrips_and_expiry_is_enforced() {
    let n = Node::started("desk-qr", Platform::Windows, "127.0.0.1").await;
    let offer = n.ep.start_pairing_offer(120).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let parsed = parse_qr_at(&offer.qr_text, now).unwrap();
    assert_eq!(parsed.sid, offer.sid);
    assert_eq!(parsed.device_id, offer.device_id);
    assert_eq!(parsed.pin_sha256, offer.pin_sha256);
    assert_eq!(parsed.host, offer.host);
    assert_eq!(parsed.port, offer.port);
    assert_eq!(
        b64url(&parsed.secret),
        offer.secret_b64,
        "the secret must travel unchanged"
    );
    // A code whose window has closed cannot be dialed, even if the sender says so.
    assert!(parse_qr_at(&offer.qr_text, now + 10_000).is_err());
    // The version is carried in the prefix, and nothing else is accepted.
    assert!(parse_qr_at(&offer.qr_text.replace("udb:1:", "udb:2:"), now).is_err());
}

fn b64url(bytes: &[u8]) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The socket pairing completed on is the session: no new connection may be
/// needed to keep it alive. Two full heartbeat cycles with no dial-back must
/// leave both sides `Connected`, which is what the real apps failed to do while
/// one platform dropped its pairing socket and tried to open a second one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_paired_session_survives_heartbeats_on_the_pairing_socket() {
    let desktop = Node::started("desk-hb", Platform::Windows, "127.0.0.1").await;
    let phone = Node::started("phone-hb", Platform::Android, "127.0.0.1").await;
    let offer = desktop.ep.start_pairing_offer(120).expect("offer");
    pair_to_connected(&desktop, &phone, &offer.qr_text).await;

    // Two intervals plus margin, and still inside the 20 s loss window.
    let cycles = Duration::from_millis(HEARTBEAT_INTERVAL_MS * 2 + 1_500);
    sleep(cycles).await;

    assert_eq!(
        desktop.state_of(&phone.device_id),
        Some(DeviceState::Connected),
        "the desktop must still hold the session it paired on"
    );
    assert_eq!(
        phone.state_of(&desktop.device_id),
        Some(DeviceState::Connected),
        "the phone must still hold the same session"
    );
}

/// A peer address learned from an *inbound* socket is only an observation: behind
/// NAT it is routinely not dialable back, so it must not be stored as a reconnect
/// endpoint. The address this side actually dialled may be.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_dialled_address_becomes_a_reconnect_endpoint() {
    let desktop = Node::started("desk-ep", Platform::Windows, "127.0.0.1").await;
    let phone = Node::started("phone-ep", Platform::Android, "127.0.0.1").await;
    let offer = desktop.ep.start_pairing_offer(120).expect("offer");
    pair_to_connected(&desktop, &phone, &offer.qr_text).await;

    let inbound = desktop
        .store
        .lock()
        .unwrap()
        .get_device(&phone.device_id)
        .unwrap();
    assert_eq!(
        inbound.last_endpoint, None,
        "the verifier only ever saw the phone dial it, which proves nothing about dialling back"
    );
    let outbound = phone
        .store
        .lock()
        .unwrap()
        .get_device(&desktop.device_id)
        .unwrap();
    assert_eq!(
        outbound.last_endpoint.as_deref(),
        Some(format!("{}:{}", offer.host, offer.port).as_str()),
        "the claimant dialled that address, so it is a verified endpoint - port included"
    );
}

/// A formatted offer or parsed QR must not contain the bootstrap pairing secret.
/// `{:?}` is how secrets escape into logs, panic messages and test output, so
/// both types carry a hand-written `Debug`. Uses a real emitted offer, because
/// the QR field set is exactly what the parser accepts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_formatted_qr_never_reveals_the_pairing_secret() {
    let n = Node::started("desk-secret", Platform::Windows, "127.0.0.1").await;
    let offer = n.ep.start_pairing_offer(120).expect("offer");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let parsed = parse_qr_at(&offer.qr_text, now).expect("an emitted offer parses back");
    assert!(
        !offer.secret_b64.is_empty(),
        "the offer does carry a secret"
    );

    for (label, shown) in [
        ("offer", format!("{offer:?}")),
        ("parsed", format!("{parsed:?}")),
    ] {
        assert!(
            !shown.contains(&offer.secret_b64),
            "{label} Debug printed the pairing secret: {shown}"
        );
        assert!(
            shown.contains("redacted"),
            "{label} Debug must say it redacted: {shown}"
        );
    }
    assert!(
        !parsed.secret.is_empty(),
        "redaction must not stop the secret being carried for use"
    );
}

/// One device, one row, in the list its trust status puts it in. Before this, a
/// transient flag left behind by a failed handshake produced an
/// `Unknown / Offline` row in the paired list, and a paired device could read
/// `Connected` and `Offline` at the same time in two different sections.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_device_is_listed_once_under_the_right_heading() {
    let desktop = Node::started("desk-once", Platform::Windows, "127.0.0.1").await;
    let phone = Node::started("phone-once", Platform::Android, "127.0.0.1").await;
    let offer = desktop.ep.start_pairing_offer(120).expect("offer");
    pair_to_connected(&desktop, &phone, &offer.qr_text).await;

    let rows = desktop.ep.list_devices();
    let mine: Vec<_> = rows
        .iter()
        .filter(|v| v.device_id == phone.device_id)
        .collect();
    assert_eq!(mine.len(), 1, "a paired device must appear exactly once");
    assert!(
        mine[0].paired,
        "and it must be marked paired by trust, not by state"
    );
    assert_eq!(mine[0].state, DeviceState::Connected);

    // The peer is discovered but never paired: it belongs to the nearby list.
    let peers: Vec<_> = rows
        .iter()
        .filter(|v| v.device_id != phone.device_id)
        .collect();
    assert!(
        peers.iter().all(|v| !v.paired),
        "nothing that is not trusted may claim to be paired: {peers:?}"
    );

    // A flag for a device this runtime has never trusted or discovered is one
    // failed handshake, not a device.
    desktop
        .ep
        .disconnect("00000000000000000000000000000000000000000000000000000000000000ff");
    let after = desktop.ep.list_devices();
    assert!(
        after
            .iter()
            .all(|v| v.device_id
                != "00000000000000000000000000000000000000000000000000000000000000ff"),
        "an unknown id with a transient flag must not become a row: {after:?}"
    );
    // The paired row survives its own disconnect, still marked paired.
    let still = after
        .iter()
        .find(|v| v.device_id == phone.device_id)
        .expect("row");
    assert!(still.paired);
}

/// A peer that stops speaking is still declared lost: keeping a session alive
/// must not come from loosening the liveness rule.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_peer_is_still_declared_lost() {
    let desktop = Node::started("desk-silent", Platform::Windows, "127.0.0.1").await;
    let phone = Node::started("phone-silent", Platform::Android, "127.0.0.1").await;
    let offer = desktop.ep.start_pairing_offer(120).expect("offer");
    pair_to_connected(&desktop, &phone, &offer.qr_text).await;

    // Drop the phone's half without a `disconnect` frame: the desktop has to
    // notice on its own clock.
    phone.ep.disconnect(&desktop.device_id);
    let gone = wait_until(
        || desktop.state_of(&phone.device_id) != Some(DeviceState::Connected),
        HEARTBEAT_TIMEOUT_MS / 1000 + 8,
    )
    .await;
    assert!(gone, "a silent peer must not stay Connected");
}

/// Collect what a real endpoint published. `RuntimeEvent` is the only thing the
/// app is allowed to see, so this is the honest way to assert that a failure is
/// reported and that consent is never offered for an unvalidated peer.
struct Recorder {
    rx: tokio::sync::mpsc::UnboundedReceiver<RuntimeEvent>,
}

impl Recorder {
    fn new(ep: &Arc<Endpoint>) -> Recorder {
        Recorder { rx: ep.subscribe() }
    }

    fn drain(&mut self) -> Vec<RuntimeEvent> {
        let mut out = Vec::new();
        while let Ok(e) = self.rx.try_recv() {
            out.push(e);
        }
        out
    }

    /// Drain until `want` is satisfied or the budget runs out: events are
    /// published by the endpoint's own tasks, so a single drain can race them.
    async fn wait_for<F: Fn(&[RuntimeEvent]) -> bool>(&mut self, want: F) -> Vec<RuntimeEvent> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let seen = self.drain();
            if want(&seen) || Instant::now() >= deadline {
                return seen;
            }
            sleep(Duration::from_millis(50)).await;
        }
    }

    /// Drain whatever arrives within `limit`, without failing when nothing does.
    /// `wait_for` panics on a timeout, which is right for an event that must come
    /// and wrong for one that must not.
    async fn wait_within(&mut self, limit: Duration) -> Vec<RuntimeEvent> {
        let mut seen = Vec::new();
        let deadline = Instant::now() + limit;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                seen.extend(self.drain());
                return seen;
            }
            match tokio::time::timeout(remaining, self.rx.recv()).await {
                Ok(Some(ev)) => seen.push(ev),
                _ => return seen,
            }
        }
    }
}

fn pairing_failures(
    events: &[RuntimeEvent],
) -> Vec<(String, String, String, String, Option<String>)> {
    events
        .iter()
        .filter_map(|e| match e {
            RuntimeEvent::PairingFailed {
                session_id,
                device_id,
                phase,
                message_type,
                code,
            } => Some((
                session_id.clone(),
                phase.clone(),
                message_type.clone(),
                code.clone(),
                device_id.clone(),
            )),
            _ => None,
        })
        .collect()
}

/// A claimant that gets as far as `pair_begin` and then lies about who it is.
/// This is the transition that used to fail with nothing published, which is why
/// the desktop showed no dialog and gave no reason.
async fn forged_offer_attempt(desktop: &Node, sid: &str, forged_device_id: &str) {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use tokio::net::TcpStream;
    use udb_net::{
        channel_binding_client, pairing_client_config, tokio_rustls, PeerCertCapture, Session,
        EXPORTER_LABEL,
    };
    use udb_proto::messages::{IdentityOfferPayload, PairBeginPayload};
    use udb_proto::{Envelope, MessageType};

    let port = desktop.ep.bound_addr().unwrap().port();
    let capture = PeerCertCapture::new();
    let connector =
        tokio_rustls::TlsConnector::from(pairing_client_config(capture).expect("pairing config"));
    let tcp = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let stream = connector
        .connect(udb_net::server_name(), tcp)
        .await
        .expect("pairing handshake");
    let _cb =
        channel_binding_client(stream.get_ref().1, EXPORTER_LABEL, sid, 32).expect("exporter");
    let mut session = Session::new(stream);

    session
        .send_envelope(&Envelope::new(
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
        ))
        .await
        .expect("send pair_begin");
    // The honest answer to `pair_begin` is the verifier's own offer, so a
    // claimant must read it before sending theirs. Check it is self-consistent:
    // its advertised id is its key, and its hash is over the bytes it sent.
    let own = tokio::time::timeout(Duration::from_secs(20), session.next_envelope())
        .await
        .expect("offer reply")
        .expect("offer frame");
    assert_eq!(own.kind, MessageType::IdentityOffer, "got {own:?}");
    let own_offer: IdentityOfferPayload = serde_json::from_value(own.payload.clone()).unwrap();
    let own_pk = STANDARD.decode(&own_offer.identity_pubkey_b64).unwrap();
    assert_eq!(own_pk.len(), 32, "an ed25519 public key is 32 bytes");
    assert_eq!(
        own_offer.device_id,
        hex::encode(&own_pk),
        "the id is the key"
    );
    let own_ca = STANDARD.decode(&own_offer.ca_cert_b64).unwrap();
    assert_eq!(
        own_offer.ca_cert_sha256,
        sha256_hex(&own_ca),
        "the pin is over the CA"
    );
    assert_eq!(own_offer.protocol_version, 1);
    assert_eq!(own_offer.name, "desk-fail");
    // An otherwise well-formed offer whose device id is not its identity key.
    session
        .send_envelope(&Envelope::new(
            MessageType::IdentityOffer,
            "identity_offer",
            0,
            serde_json::to_value(IdentityOfferPayload {
                device_id: forged_device_id.to_string(),
                identity_pubkey_b64: base64_std(&[9u8; 32]),
                ca_cert_b64: base64_std(b"a-ca"),
                ca_cert_sha256: sha256_hex(b"a-ca"),
                name: "phone".into(),
                platform: Platform::Android,
                protocol_version: 1,
                capabilities: vec!["pairing".into()],
            })
            .unwrap(),
        ))
        .await
        .expect("send forged offer");
    // The endpoint must answer with an auth_failure naming the same code.
    let reply = tokio::time::timeout(Duration::from_secs(20), session.next_envelope())
        .await
        .expect("a reply")
        .expect("a frame");
    assert_eq!(reply.kind, MessageType::AuthFailure, "got {:?}", reply);
}

fn base64_std(bytes: &[u8]) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    STANDARD.encode(bytes)
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_peer_identity_publishes_exactly_one_failure_and_no_consent() {
    let desktop = Node::started("desk-fail", Platform::Windows, "127.0.0.1").await;
    let offer = desktop.ep.start_pairing_offer(120).expect("offer");
    let mut rec = Recorder::new(&desktop.ep);

    forged_offer_attempt(&desktop, &offer.sid, "deadbeef").await;

    let events = rec.wait_for(|e| !pairing_failures(e).is_empty()).await;

    let failures = pairing_failures(&events);
    assert_eq!(
        failures.len(),
        1,
        "one failed transition must publish exactly one failure event, got {failures:?}"
    );
    let (session_id, phase, message_type, code, device_id) = &failures[0];
    assert_eq!(
        session_id, &offer.sid,
        "the event must name the pairing session"
    );
    assert_eq!(phase, "await_peer_offer", "and the state the engine was in");
    assert_eq!(
        message_type, "identity_offer",
        "and the frame that broke it"
    );
    assert_eq!(code, "identity_mismatch", "with the coarse code");
    assert_eq!(
        device_id, &None,
        "a peer whose identity did not validate must not be reported as known"
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, RuntimeEvent::PairingRequested { .. })),
        "failed validation must never produce a consent request"
    );
    // The pending pairing must be gone, so the UI has nothing left to approve.
    assert!(
        desktop.ep.approve_current_pairing().is_err(),
        "a refused pairing must not leave a pending approval behind"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replayed_offer_publishes_one_failure_on_each_side() {
    let desktop = Node::started("desk-replay", Platform::Windows, "127.0.0.1").await;
    let phone = Node::started("phone-replay", Platform::Android, "127.0.0.1").await;
    let offer = desktop.ep.start_pairing_offer(120).expect("offer");
    pair_to_connected(&desktop, &phone, &offer.qr_text).await;

    // A third device replays the consumed QR string.
    let stranger = Node::started("stranger-replay", Platform::Android, "127.0.0.1").await;
    let mut d_rec = Recorder::new(&desktop.ep);
    let mut s_rec = Recorder::new(&stranger.ep);

    let res = stranger.ep.pair_with_qr(&offer.qr_text).await;
    assert!(res.is_err(), "a consumed offer must be refused: {res:?}");

    let stranger_events = s_rec.wait_for(|e| !pairing_failures(e).is_empty()).await;
    let desktop_events = d_rec.drain();

    let d_codes = pairing_failures(&desktop_events)
        .into_iter()
        .map(|f| f.3)
        .collect::<Vec<_>>();
    assert_eq!(
        d_codes.len(),
        1,
        "the verifier must publish one failure: {d_codes:?}"
    );
    assert_eq!(d_codes[0], "no_active_offer", "and name why: {d_codes:?}");

    let s_codes = pairing_failures(&stranger_events)
        .into_iter()
        .map(|f| f.3)
        .collect::<Vec<_>>();
    assert_eq!(
        s_codes.len(),
        1,
        "the claimant must publish one failure: {s_codes:?}"
    );
    assert_eq!(
        udb_net::runtime::pairing_failure::category(&s_codes[0]),
        udb_net::runtime::pairing_failure::REJECTED,
        "the peer refused, which is a rejection, not a silent stall"
    );
}

/// The UI has to render five different sentences, so the classifier must give
/// five different answers and never invent a benign one for an unknown code.
#[test]
fn every_failure_category_is_distinguishable() {
    use udb_net::runtime::pairing_failure as pf;
    let cases = [
        ("peer_rejected", pf::REJECTED),
        ("rejected_locally", pf::REJECTED),
        ("consent_timeout", pf::REJECTED),
        ("pin_mismatch", pf::IDENTITY),
        ("identity_mismatch", pf::IDENTITY),
        ("transcript_mismatch", pf::IDENTITY),
        ("version_mismatch", pf::PROTOCOL),
        ("invalid_transition", pf::PROTOCOL),
        ("timeout", pf::CONNECTION),
        ("connection_lost", pf::CONNECTION),
        ("peer_disconnected", pf::CONNECTION),
        ("internal_error", pf::INTERNAL),
        ("something_nobody_predicted", pf::INTERNAL),
    ];
    for (code, want) in cases {
        assert_eq!(pf::category(code), want, "code {code}");
    }
    let distinct: std::collections::HashSet<&str> = [
        pf::REJECTED,
        pf::IDENTITY,
        pf::PROTOCOL,
        pf::CONNECTION,
        pf::INTERNAL,
    ]
    .into_iter()
    .collect();
    assert_eq!(
        distinct.len(),
        5,
        "the five outcomes must be five distinct labels"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn firewall_diagnostic_is_reported_never_silent_on_windows() {
    let n = Node::started("desk4", Platform::Windows, "127.0.0.1").await;
    // On Windows the check runs a real netsh query; it returns either concrete
    // guidance or `None` when inbound is already permitted. It must never panic.
    if cfg!(windows) {
        if let Some(note) = n.ep.firewall_note() {
            assert!(
                note.contains("netsh advfirewall"),
                "note must carry a real command"
            );
        }
    } else {
        assert!(n.ep.firewall_note().is_none());
    }
}

// ---------- M0: demultiplexing on a real, live session ----------

/// Pair with a running endpoint as a raw claimant and **keep the socket**.
///
/// A second `Endpoint` cannot be used here: its own session task would own the
/// socket, and the point of this test is to push mixed frame kinds at the real
/// `serve_live` loop from the outside.
///
/// The claimant sends *its node's* capability list, exactly as `pair_with_qr`
/// does, because that list is what the verifier persists in the device record and
/// therefore what capability gating reads back. Hardcoding it here would hide the
/// one fact a gating test needs to vary.
async fn raw_pair_and_keep_socket(
    claimant: &Node,
    offer: &QrOffer,
) -> Session<tokio_rustls::client::TlsStream<TcpStream>> {
    let capture = PeerCertCapture::new();
    let connector =
        tokio_rustls::TlsConnector::from(pairing_client_config(capture).expect("pairing config"));
    let tcp = TcpStream::connect(("127.0.0.1", offer.port))
        .await
        .expect("connect");
    let stream = connector
        .connect(udb_net::server_name(), tcp)
        .await
        .expect("pairing tls");
    let cb = channel_binding_client(stream.get_ref().1, EXPORTER_LABEL, &offer.sid, 32)
        .expect("exporter");
    let mut session = Session::new(stream);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let material = LocalMaterial {
        identity_pubkey: claimant.keypair.public_key(),
        name: "raw-claimant".into(),
        platform: Platform::Android,
        ca_cert_der: claimant.ca_der.clone(),
        capabilities: claimant.capabilities.clone(),
        pairing_secret: base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&offer.secret_b64)
            .expect("secret"),
        sid: offer.sid.clone(),
        channel_binding: cb,
        now,
        expires_at: offer.expires_at,
    };
    let mut engine = PairEngine::claimant(material, claimant.keypair.clone());
    let mut outbox: VecDeque<Envelope> = VecDeque::from(engine.start().expect("start").send);
    let mut approved = false;
    loop {
        while let Some(e) = outbox.pop_front() {
            session.send_envelope(&e).await.expect("send");
        }
        let env = session.next_envelope().await.expect("recv");
        let step = engine.on_envelope(&env).expect("engine accepted frame");
        if let Some(code) = step.failed {
            panic!("raw pairing failed: {code}");
        }
        for e in step.send {
            outbox.push_back(e);
        }
        if step.complete.is_some() {
            // Flush the tail (`session_ready`) before handing the socket back.
            // Returning here without it leaves the verifier waiting on a frame
            // that will never come - the same trap `tests/pairing.rs` documents.
            while let Some(e) = outbox.pop_front() {
                session.send_envelope(&e).await.expect("flush tail");
            }
            return session;
        }
        if step.awaiting_user && !approved && engine.peer_info().is_some() {
            approved = true;
            let s = engine.user_approve().expect("auto-consent");
            for e in s.send {
                outbox.push_back(e);
            }
        }
    }
}

/// The M0 gate: an authenticated session must carry control and data frames at
/// the same time. Ten chunks, three heartbeat cycles, and the session is still
/// `Connected` with every chunk delivered in order.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_live_session_survives_mixed_control_and_data_traffic() {
    let desktop = Node::started("desk-demux", Platform::Windows, "127.0.0.1").await;
    let phone = Node::started("phone-demux", Platform::Android, "127.0.0.1").await;
    let offer = desktop.ep.start_pairing_offer(120).expect("offer");

    let d = desktop.ep.clone();
    let approver = tokio::spawn(async move { approve_when_pending(&d).await });
    let mut session = raw_pair_and_keep_socket(&phone, &offer).await;
    approver.await.unwrap();
    // The verifier registers the session a moment after the claimant's run
    // completes, so wait for it rather than assume the two are in lockstep.
    let live = wait_until(
        || desktop.state_of(&phone.device_id) == Some(DeviceState::Connected),
        15,
    )
    .await;
    assert!(
        live,
        "the session must be live before any data is sent, got {:?}",
        desktop.state_of(&phone.device_id)
    );

    // Claim the data queue *before* sending, so routing has somewhere to put it.
    let mut data_rx = desktop
        .ep
        .data_frames(&phone.device_id)
        .await
        .expect("data seam");

    const CHUNKS: u64 = 10;
    for i in 0..CHUNKS {
        let c = Chunk::new(1, i, i * 64, vec![i as u8; 64], i + 1 == CHUNKS);
        session.send_chunk(&c).await.expect("send chunk");
    }

    // Three heartbeat cycles with the chunks already in flight. Each ping the
    // desktop sends is answered, so the control path is exercised alongside.
    let mut pings = 0u32;
    let deadline = Instant::now() + Duration::from_millis(HEARTBEAT_INTERVAL_MS * 3 + 6_000);
    while pings < 3 && Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_secs(4), session.next_inbound()).await {
            Ok(Ok(Inbound::Control(env))) if env.kind == MessageType::Ping => {
                session
                    .send_envelope(&Envelope::new(
                        MessageType::Pong,
                        env.id.clone(),
                        0,
                        serde_json::Value::Null,
                    ))
                    .await
                    .expect("pong");
                pings += 1;
            }
            Ok(Ok(Inbound::Control(env))) => {
                assert_eq!(env.kind, MessageType::Pong, "unexpected control frame")
            }
            Ok(Ok(Inbound::Data(_))) => {}
            Ok(Err(e)) => panic!("session died under mixed traffic after {pings} pings: {e:?}"),
            Err(_) => continue,
        }
    }
    assert_eq!(
        pings, 3,
        "three heartbeat cycles must complete with data flowing"
    );

    let mut got = Vec::new();
    while let Ok(c) = data_rx.try_recv() {
        got.push(c);
    }
    assert_eq!(
        got.len(),
        CHUNKS as usize,
        "every data frame must reach its consumer"
    );
    for (i, c) in got.iter().enumerate() {
        assert_eq!(c.stream_id, 1, "stream id must survive framing");
        assert_eq!(c.offset, (i as u64) * 64, "offsets must arrive in order");
        assert!(c.verify(), "chunk digest must survive framing");
    }
    drop(data_rx);

    assert_eq!(
        desktop.state_of(&phone.device_id),
        Some(DeviceState::Connected),
        "ten data frames and three heartbeats must not close the session"
    );

    // A malformed chunk is still a protocol failure, not something to skip past.
    session
        .send_frame(FrameKind::Data, &[1, 2, 3])
        .await
        .expect("send malformed frame");
    let gone = wait_until(
        || desktop.state_of(&phone.device_id) != Some(DeviceState::Connected),
        15,
    )
    .await;
    assert!(
        gone,
        "an undecodable data frame must end the session safely"
    );
}

// ---------- M1: a real file over the session Phase 1 established ----------

type PeerSession = Session<tokio_rustls::client::TlsStream<TcpStream>>;

/// Act as the receiving side with the same rules the Android app applies:
/// validate the metadata, answer before any byte is written, hash what actually
/// arrived, and only then report it verified. Heartbeat pings that land in the
/// middle of the file are answered, because they are ordinary traffic here.
///
/// Returns the digest computed from the bytes that arrived.
async fn peer_receives(
    peer: &mut PeerSession,
    accept: bool,
    decline_reason: &str,
) -> (String, u64) {
    use udb_proto::messages::{TransferAcceptPayload, TransferBeginPayload, TransferResultPayload};

    let begin = loop {
        match peer.next_inbound().await.expect("begin frame") {
            Inbound::Control(env) if env.kind == MessageType::TransferBegin => {
                break serde_json::from_value::<TransferBeginPayload>(env.payload)
                    .expect("begin payload");
            }
            Inbound::Control(env) if env.kind == MessageType::Ping => {
                pong(peer, env.id.clone()).await;
            }
            Inbound::Control(env) => {
                panic!("unexpected frame before transfer_begin: {:?}", env.kind)
            }
            Inbound::Data(_) => panic!("a chunk arrived before this side accepted the transfer"),
        }
    };

    let answer = TransferAcceptPayload {
        stream_id: begin.stream_id,
        accepted: accept,
        reason: if accept {
            None
        } else {
            Some(decline_reason.to_string())
        },
        // A peer in these tests is an M1/M2 device: it does not do flow control,
        // so the sender must not wait for credit that will never come, and it opens
        // no epoch, which also means it cannot pause.
        window_chunks: 0,
        resume_from: 0,
        generation: None,
    };
    peer.send_envelope(&Envelope::new(
        MessageType::TransferAccept,
        format!("accept-{}", begin.stream_id),
        0,
        serde_json::to_value(&answer).unwrap(),
    ))
    .await
    .expect("accept");
    if !accept {
        return (String::new(), 0);
    }

    let mut got: Vec<u8> = Vec::new();
    let mut declared: Option<String> = None;
    while declared.is_none() {
        match peer.next_inbound().await.expect("chunk or completion") {
            Inbound::Data(c) => {
                assert_eq!(c.stream_id, begin.stream_id, "chunk must carry this stream");
                assert_eq!(c.offset, got.len() as u64, "offset must continue the file");
                assert_eq!(
                    c.seq,
                    c.offset / begin.chunk_size as u64,
                    "sequence must match the offset"
                );
                assert!(c.verify(), "chunk digest must verify");
                got.extend_from_slice(&c.data);
                if c.final_chunk {
                    assert_eq!(
                        got.len() as u64,
                        begin.size,
                        "declared size must equal the bytes sent"
                    );
                }
            }
            Inbound::Control(env) if env.kind == MessageType::Ping => {
                pong(peer, env.id.clone()).await;
            }
            Inbound::Control(env) if env.kind == MessageType::TransferComplete => {
                let p: udb_proto::messages::TransferCompletePayload =
                    serde_json::from_value(env.payload).expect("complete payload");
                declared = Some(p.file_sha256);
            }
            Inbound::Control(env) => {
                panic!("unexpected frame during the file: {:?}", env.kind)
            }
        }
    }

    let actual = sha256_hex(&got);
    assert_eq!(
        Some(&actual),
        declared.as_ref(),
        "the sender's digest must equal the bytes that arrived"
    );
    let result = TransferResultPayload {
        stream_id: begin.stream_id,
        verified: true,
        expected_sha256: actual.clone(),
        actual_sha256: actual.clone(),
        received_bytes: got.len() as u64,
        message: "verified".into(),
    };
    peer.send_envelope(&Envelope::new(
        MessageType::TransferResult,
        format!("result-{}", begin.stream_id),
        0,
        serde_json::to_value(&result).unwrap(),
    ))
    .await
    .expect("result");
    (actual, got.len() as u64)
}

async fn pong(peer: &mut PeerSession, ref_id: String) {
    peer.send_envelope(&Envelope::new(
        MessageType::Pong,
        ref_id,
        0,
        serde_json::Value::Null,
    ))
    .await
    .expect("pong");
}

/// The device id of the single live session on a desktop endpoint.
fn live_device(desktop: &Node) -> String {
    desktop
        .ep
        .list_devices()
        .into_iter()
        .find(|dv| dv.state == DeviceState::Connected)
        .expect("a live session")
        .device_id
}

/// Send one file from a real desktop endpoint over its live session, with the
/// test peer receiving it the way the Android app does.
async fn one_transfer(
    desktop: &Node,
    peer: &mut PeerSession,
    path: std::path::PathBuf,
    stream_id: u64,
) -> (String, u64, u64) {
    let device_id = live_device(desktop);
    let mut io = desktop
        .ep
        .transfer_io(&device_id)
        .await
        .expect("the transfer seam for a live session");
    let mut noop = |_p: &udb_net::TransferProgress| {};
    let req = TransferRequest {
        stream_id,
        path,
        chunk_size: 64 * 1024,
        resume_from: 0,
        accept_timeout: Duration::from_secs(60),
        result_timeout: Duration::from_secs(60),
        control: None,
    };
    let (report, arrived) = tokio::join!(
        send_transfer(&mut io, &req, &mut noop),
        peer_receives(peer, true, "unused"),
    );
    // Hand the conversation back before asserting, so a following transfer on
    // the same session can take the reply queue. One transfer at a time per
    // session is the seam's rule, not a suggestion.
    drop(io);
    let report = report.expect("the transfer must succeed");
    let (peer_digest, peer_bytes) = arrived;
    assert!(
        report.verified,
        "the receiver must report its own verification"
    );
    assert_eq!(
        report.sha256, peer_digest,
        "both sides must compute the same digest"
    );
    assert_eq!(
        report.received_sha256, peer_digest,
        "and hear the peer's digest back"
    );
    assert_eq!(report.bytes_sent, peer_bytes, "byte counts must agree");
    (report.sha256, report.size, peer_bytes)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_real_file_streams_over_a_live_authenticated_session() {
    // One pair of real endpoints carries the whole M1 story: a file crosses an
    // existing session, a refusal costs nothing, and the session is still usable
    // afterwards. Creating endpoints is expensive here (real mDNS in-process), so
    // this stays one test rather than three that each add contention to the
    // Phase 1 tests running beside them.
    let desktop = Node::started("desk-send", Platform::Windows, "127.0.0.1").await;
    let phone = Node::started("phone-recv", Platform::Android, "127.0.0.1").await;
    let offer = desktop.ep.start_pairing_offer(120).expect("offer");
    let d = desktop.ep.clone();
    let approver = tokio::spawn(async move { approve_when_pending(&d).await });
    let mut peer = raw_pair_and_keep_socket(&phone, &offer).await;
    approver.await.unwrap();
    let live = wait_until(
        || desktop.state_of(&phone.device_id) == Some(DeviceState::Connected),
        15,
    )
    .await;
    assert!(live, "the session must be live before a transfer starts");

    let dir = tempfile::tempdir().unwrap();
    let payload: Vec<u8> = (0..128 * 1024).map(|i| (i % 251) as u8).collect();
    let src = dir.path().join("payload.bin");
    std::fs::write(&src, &payload).unwrap();

    let (sha, size, arrived) = one_transfer(&desktop, &mut peer, src.clone(), 5001).await;
    assert_eq!(
        sha,
        sha256_hex(&payload),
        "the digest must be of the real file"
    );
    assert_eq!(size, payload.len() as u64);
    assert_eq!(arrived, size);

    // The point of M1: a file crossed and the session is still there after it.
    assert_eq!(
        desktop.state_of(&phone.device_id),
        Some(DeviceState::Connected),
        "a transfer must not disturb the session it ran on"
    );

    // A second transfer works on the same session, because the first gave the
    // reply queue back when it finished.
    let (second, _, _) = one_transfer(&desktop, &mut peer, src.clone(), 5002).await;
    assert_eq!(second, sha256_hex(&payload));

    // A refusal must not cost the session either: the peer says no before any
    // byte crosses, and the sender learns the reason.
    let device_id = live_device(&desktop);
    let mut io = desktop
        .ep
        .transfer_io(&device_id)
        .await
        .expect("the transfer seam for a live session");
    let mut noop = |_p: &udb_net::TransferProgress| {};
    let req = TransferRequest {
        stream_id: 5003,
        path: src.clone(),
        chunk_size: 64 * 1024,
        resume_from: 0,
        accept_timeout: Duration::from_secs(30),
        result_timeout: Duration::from_secs(30),
        control: None,
    };
    let (report, declined) = tokio::join!(
        send_transfer(&mut io, &req, &mut noop),
        peer_receives(&mut peer, false, "user declined"),
    );
    let _ = declined;
    drop(io);
    let err = report.unwrap_err();
    assert!(
        err.to_string().contains("user declined"),
        "the reason must cross the wire: {err}"
    );
    assert_eq!(
        desktop.state_of(&phone.device_id),
        Some(DeviceState::Connected),
        "a refusal must not cost the session"
    );

    // And after the refusal the same session still carries a real file.
    let bigger: Vec<u8> = (0..64 * 1024).map(|i| (i % 199) as u8).collect();
    std::fs::write(&src, &bigger).unwrap();
    let (sha, size, _) = one_transfer(&desktop, &mut peer, src, 5004).await;
    assert_eq!(sha, sha256_hex(&bigger));
    assert_eq!(size, bigger.len() as u64);
    assert_eq!(
        desktop.state_of(&phone.device_id),
        Some(DeviceState::Connected),
        "three transfers and one refusal must leave the session standing"
    );
}

// ---------- M2: Android -> Windows, the reverse direction on the same seams ----------

fn complete_frame(stream_id: u64, sha: &str) -> Envelope {
    Envelope::new(
        MessageType::TransferComplete,
        format!("complete-{stream_id}"),
        0,
        serde_json::to_value(udb_proto::messages::TransferCompletePayload {
            stream_id,
            file_sha256: sha.to_string(),
        })
        .unwrap(),
    )
}

fn begin_frame_from(
    stream_id: u64,
    name: &str,
    payload: &[u8],
    chunk_size: usize,
    sha: &str,
) -> Envelope {
    use udb_proto::messages::TransferBeginPayload;
    let begin = TransferBeginPayload {
        stream_id,
        name: name.to_string(),
        size: payload.len() as u64,
        chunk_size: chunk_size as u32,
        file_sha256: sha.to_string(),
        resume_from: 0,
        mime: None,
    };
    Envelope::new(
        MessageType::TransferBegin,
        format!("begin-{stream_id}"),
        0,
        serde_json::to_value(&begin).unwrap(),
    )
}

/// Read one frame from the peer with a deadline. A transfer test must fail loudly
/// when the implementation stops answering, never hang a test runner forever.
async fn peer_next(peer: &mut PeerSession) -> Envelope {
    match tokio::time::timeout(Duration::from_secs(20), peer.next_envelope()).await {
        Ok(Ok(env)) => env,
        Ok(Err(e)) => panic!("the peer's session died: {e:?}"),
        Err(_) => panic!("no frame from the desktop within 20s"),
    }
}

/// Wait for the receiver's answer, answering any heartbeat that arrives first.
/// A transfer decision and a ping share one socket, and the order between them is
/// the peer's business, not this test's.
async fn wait_for_accept_payload(
    peer: &mut PeerSession,
) -> udb_proto::messages::TransferAcceptPayload {
    loop {
        let env = peer_next(peer).await;
        match env.kind {
            MessageType::Ping => pong_back(peer, env.id.clone()).await,
            MessageType::Pong => {}
            MessageType::TransferAccept => {
                return serde_json::from_value(env.payload).unwrap();
            }
            other => panic!("expected transfer_accept, got {other:?}"),
        }
    }
}

/// Wait for the receiver's answer, answering any heartbeat that arrives first.
/// A transfer decision and a ping share one socket, and the order between them is
/// the peer's business, not this test's.
async fn wait_for_accept(peer: &mut PeerSession) -> bool {
    wait_for_accept_payload(peer).await.accepted
}

async fn pong_back(peer: &mut PeerSession, ref_id: String) {
    peer.send_envelope(&Envelope::new(
        MessageType::Pong,
        ref_id,
        0,
        serde_json::Value::Null,
    ))
    .await
    .expect("pong");
}

/// The peer's side of an outgoing transfer: wait for this device's answer, and
/// only stream after it says yes. This is the same contract the Android sender
/// implements, so the desktop receiver is tested against the real protocol.
/// Returns the answer the desktop gave.
async fn peer_stream_after_answer(
    peer: &mut PeerSession,
    stream_id: u64,
    payload: &[u8],
    chunk_size: usize,
    declared_sha: Option<&str>,
    cancel_after: Option<usize>,
) -> bool {
    let accepted = wait_for_accept(peer).await;
    if !accepted {
        return false;
    }

    let sha = declared_sha
        .map(str::to_string)
        .unwrap_or_else(|| sha256_hex(payload));
    let mut offset = 0usize;
    let mut seq = 0u64;
    while offset < payload.len() {
        if let Some(stop_after) = cancel_after {
            if (offset / chunk_size) >= stop_after {
                peer.send_envelope(&Envelope::new(
                    MessageType::TransferCancel,
                    format!("cancel-{stream_id}"),
                    0,
                    serde_json::json!({ "stream_id": stream_id }),
                ))
                .await
                .expect("cancel");
                return true;
            }
        }
        let end = (offset + chunk_size).min(payload.len());
        let last = end == payload.len();
        peer.send_chunk(&Chunk::new(
            stream_id,
            seq,
            offset as u64,
            payload[offset..end].to_vec(),
            last,
        ))
        .await
        .expect("chunk");
        offset = end;
        seq += 1;
    }
    if payload.is_empty() {
        peer.send_chunk(&Chunk::new(stream_id, 0, 0, Vec::new(), true))
            .await
            .expect("final empty chunk");
    }
    peer.send_envelope(&complete_frame(stream_id, &sha))
        .await
        .expect("complete");
    true
}

/// Read the receiver's verdict, answering heartbeats and skipping the pong of any
/// ping we sent ourselves.
async fn peer_read_result(
    peer: &mut PeerSession,
    stream_id: u64,
) -> udb_proto::messages::TransferResultPayload {
    loop {
        let env = peer_next(peer).await;
        match env.kind {
            MessageType::Ping => pong_back(peer, env.id.clone()).await,
            MessageType::Pong => {}
            // Flow control: the receiver is saying how many chunks it has consumed.
            // A peer that sends a file has to be ready to hear this while it waits
            // for the verdict, exactly as it is ready to hear a ping.
            MessageType::TransferCredit => {}
            MessageType::TransferResult => {
                let p: udb_proto::messages::TransferResultPayload =
                    serde_json::from_value(env.payload).unwrap();
                assert_eq!(
                    p.stream_id, stream_id,
                    "the verdict must be about this stream"
                );
                return p;
            }
            other => panic!("expected transfer_result, got {other:?}"),
        }
    }
}

/// Claim the desktop's incoming seam and receive, the way the application command does.
async fn desktop_receives(
    ep: Arc<Endpoint>,
    device_id: String,
    begin: udb_proto::messages::TransferBeginPayload,
    dest: std::path::PathBuf,
) -> (udb_net::Result<udb_net::Received>, u64) {
    use udb_net::receive_announced_file;
    let mut io = match ep.transfer_receiver(&device_id).await {
        Some(io) => io,
        None => panic!("the incoming seam for a live session"),
    };
    let mut high_water = 0u64;
    let mut sink = |done: u64| {
        assert!(done >= high_water, "received bytes must not go backwards");
        high_water = done;
    };
    let result = receive_announced_file(
        &mut io,
        &begin,
        &dest,
        udb_net::DEFAULT_IDLE_TIMEOUT,
        &mut sink,
    )
    .await;
    drop(io);
    (result, high_water)
}

fn has_offer(events: &[RuntimeEvent], stream_id: Option<u64>) -> bool {
    events.iter().any(|e| match e {
        RuntimeEvent::TransferOffered { stream_id: s, .. } => {
            stream_id.map(|want| want == *s).unwrap_or(true)
        }
        _ => false,
    })
}

fn offered_from(events: &[RuntimeEvent]) -> udb_proto::messages::TransferBeginPayload {
    for e in events {
        if let RuntimeEvent::TransferOffered {
            stream_id,
            name,
            size,
            chunk_size,
            file_sha256,
            resume_from,
            ..
        } = e
        {
            return udb_proto::messages::TransferBeginPayload {
                stream_id: *stream_id,
                name: name.clone(),
                size: *size,
                chunk_size: *chunk_size,
                file_sha256: file_sha256.clone(),
                resume_from: *resume_from,
                mime: None,
            };
        }
    }
    panic!("no transfer offer was published to the application");
}

// ---------- M6: clipboard on the same session a transfer is using ----------

/// One clipboard item, built the way `udb-net::clipboard` builds it: the digest is
/// computed here rather than claimed, so a test can tell the two apart.
fn clip_payload(text: &str) -> udb_proto::messages::ClipboardSetPayload {
    udb_proto::messages::ClipboardSetPayload {
        rev: 1,
        kind: "text".into(),
        text: text.into(),
        sha256: sha256_hex(text.as_bytes()),
        bytes: text.len() as u64,
        sensitive: false,
    }
}

/// A peer's push of its current clipboard. The payload is `to_value`d, not
/// `to_string`ed, so the key order on the wire is the sorted one the schema says.
fn clipboard_set_frame(p: &udb_proto::messages::ClipboardSetPayload) -> Envelope {
    Envelope::new(
        MessageType::ClipboardSet,
        format!("clip-{}", p.rev),
        0,
        serde_json::to_value(p).unwrap(),
    )
}

fn has_clipboard(events: &[RuntimeEvent], rev: u64) -> bool {
    events.iter().any(|e| {
        matches!(e, RuntimeEvent::ClipboardReceived { rev: r, .. } if *r == rev)
    })
}

/// The clipboard event, in full. The destructuring is deliberately exhaustive:
/// a `text` field added to the variant by a later change breaks this pattern and
/// so breaks every test here, which is the cheapest guard there is against content
/// starting to ride an event it was never allowed on.
fn clipboard_from(events: &[RuntimeEvent]) -> (String, u64, String, u64, bool) {
    events
        .iter()
        .find_map(|e| match e {
            RuntimeEvent::ClipboardReceived {
                device_id,
                rev,
                sha256,
                bytes,
                sensitive,
            } => Some((
                device_id.clone(),
                *rev,
                sha256.clone(),
                *bytes,
                *sensitive,
            )),
            _ => None,
        })
        .expect("a clipboard event")
}

/// Pair a desktop with a raw peer and hand back both, connected and heartbeat-live.
async fn paired_raw_peer(desktop_name: &str, phone_name: &str) -> (Node, PeerSession) {
    let desktop = Node::started(desktop_name, Platform::Windows, "127.0.0.1").await;
    let phone = Node::started(phone_name, Platform::Android, "127.0.0.1").await;
    let offer = desktop.ep.start_pairing_offer(120).expect("offer");
    let d = desktop.ep.clone();
    let approver = tokio::spawn(async move { approve_when_pending(&d).await });
    let peer = raw_pair_and_keep_socket(&phone, &offer).await;
    approver.await.unwrap();
    let live = wait_until(
        || desktop.state_of(&phone.device_id) == Some(DeviceState::Connected),
        15,
    )
    .await;
    assert!(live, "the session must be live before a transfer");
    (desktop, peer)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_incoming_android_file_is_offered_then_written_after_acceptance() {
    let (desktop, mut peer) = paired_raw_peer("desk-in", "phone-out").await;
    let device_id = live_device(&desktop);
    let mut rec = Recorder::new(&desktop.ep.clone());

    let dir = tempfile::tempdir().unwrap();
    let payload: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let sha = sha256_hex(&payload);
    let stream_id = 7001u64;

    // The offer arrives first, and only the application can decide.
    peer.send_envelope(&begin_frame_from(
        stream_id,
        "photo.jpg",
        &payload,
        64 * 1024,
        &sha,
    ))
    .await
    .expect("begin");
    let events = rec.wait_for(|e| has_offer(e, None)).await;
    let begin = offered_from(&events);
    assert_eq!(begin.stream_id, stream_id);
    assert_eq!(begin.name, "photo.jpg");
    assert_eq!(begin.size, payload.len() as u64);
    assert_eq!(
        begin.file_sha256, sha,
        "the offer must carry the declared digest"
    );

    let ep = desktop.ep.clone();
    let id = device_id.clone();
    let dest = dir.path().join("photo.jpg");
    let receive = tokio::spawn(async move { desktop_receives(ep, id, begin, dest).await });

    let accepted =
        peer_stream_after_answer(&mut peer, stream_id, &payload, 64 * 1024, None, None).await;
    assert!(accepted, "the desktop must have accepted");
    let result = peer_read_result(&mut peer, stream_id).await;
    assert!(
        result.verified,
        "the desktop must report its own verification: {result:?}"
    );
    assert_eq!(result.actual_sha256, sha);
    assert_eq!(result.received_bytes, payload.len() as u64);

    let (received, high_water) = receive.await.unwrap();
    let received = received.expect("the incoming transfer must verify");
    assert_eq!(
        received.sha256, sha,
        "the desktop must compute the same digest"
    );
    assert_eq!(received.size, payload.len() as u64);
    assert_eq!(
        high_water,
        payload.len() as u64,
        "every byte must be reported"
    );
    assert_eq!(std::fs::read(&received.path).unwrap(), payload);
    assert!(
        !dir.path().join("photo.jpg.part").exists(),
        "the staged file must not survive publication"
    );
    assert_eq!(
        desktop.state_of(&device_id),
        Some(DeviceState::Connected),
        "an incoming file must not disturb the session it arrived on"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_declined_incoming_transfer_asks_for_no_bytes() {
    let (desktop, mut peer) = paired_raw_peer("desk-decline-in", "phone-decline-out").await;
    let device_id = live_device(&desktop);
    let mut rec = Recorder::new(&desktop.ep.clone());

    let dir = tempfile::tempdir().unwrap();
    let payload = b"this must not arrive".to_vec();
    let sha = sha256_hex(&payload);
    let stream_id = 7002u64;

    peer.send_envelope(&begin_frame_from(
        stream_id,
        "private.txt",
        &payload,
        4096,
        &sha,
    ))
    .await
    .expect("begin");
    rec.wait_for(|e| has_offer(e, None)).await;

    // The user declines: refuse on the seam and release it, receiving nothing.
    let mut io = desktop
        .ep
        .transfer_receiver(&device_id)
        .await
        .expect("incoming seam");
    io.decline_offer(stream_id, "user declined")
        .await
        .expect("refusal sent");
    drop(io);

    let refusal = wait_for_accept_payload(&mut peer).await;
    assert!(!refusal.accepted, "the offer must be refused");
    assert_eq!(
        refusal.reason.as_deref(),
        Some("user declined"),
        "the sender must learn why"
    );

    assert_eq!(
        desktop.state_of(&device_id),
        Some(DeviceState::Connected),
        "a refusal must not cost the session"
    );
    // And the same session can still receive a file the user does accept.
    let bigger: Vec<u8> = (0..40_000u32).map(|i| (i % 199) as u8).collect();
    let sha2 = sha256_hex(&bigger);
    let stream_id = 7003u64;
    peer.send_envelope(&begin_frame_from(
        stream_id,
        "later.bin",
        &bigger,
        16 * 1024,
        &sha2,
    ))
    .await
    .expect("begin");
    let events = rec.wait_for(|e| has_offer(e, Some(7003))).await;
    let begin = offered_from(&events);
    let ep = desktop.ep.clone();
    let id = device_id.clone();
    let dest = dir.path().join("later.bin");
    let receive = tokio::spawn(async move { desktop_receives(ep, id, begin, dest).await });
    assert!(peer_stream_after_answer(&mut peer, stream_id, &bigger, 16 * 1024, None, None).await);
    peer_read_result(&mut peer, stream_id).await;
    let (received, _) = receive.await.unwrap();
    assert_eq!(received.expect("second transfer").sha256, sha2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_incoming_file_with_a_bad_digest_is_not_published() {
    let (desktop, mut peer) = paired_raw_peer("desk-badhash", "phone-badhash").await;
    let device_id = live_device(&desktop);
    let mut rec = Recorder::new(&desktop.ep.clone());

    let dir = tempfile::tempdir().unwrap();
    let payload: Vec<u8> = (0..9_000u32).map(|i| (i % 97) as u8).collect();
    let lie = sha256_hex(b"an entirely different file");
    let stream_id = 7004u64;

    peer.send_envelope(&begin_frame_from(
        stream_id, "lied.bin", &payload, 4096, &lie,
    ))
    .await
    .expect("begin");
    let events = rec.wait_for(|e| has_offer(e, Some(7004))).await;
    let begin = offered_from(&events);

    let ep = desktop.ep.clone();
    let id = device_id.clone();
    let dest = dir.path().join("lied.bin");
    let receive = tokio::spawn(async move { desktop_receives(ep, id, begin, dest).await });
    assert!(
        peer_stream_after_answer(&mut peer, stream_id, &payload, 4096, Some(&lie), None).await,
        "the desktop accepts on the declared digest, then checks its own"
    );
    let result = peer_read_result(&mut peer, stream_id).await;
    assert!(
        !result.verified,
        "a digest mismatch must be reported as failure"
    );

    let (received, _) = receive.await.unwrap();
    let err = received.unwrap_err();
    assert!(
        matches!(err, udb_net::NetError::Integrity),
        "expected an integrity failure, got {err:?}"
    );
    let names: Vec<String> = dir
        .path()
        .read_dir()
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        names.is_empty(),
        "a failed transfer must leave nothing behind: {names:?}"
    );
    assert_eq!(desktop.state_of(&device_id), Some(DeviceState::Connected));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_incoming_transfer_cancelled_mid_file_publishes_nothing() {
    let (desktop, mut peer) = paired_raw_peer("desk-cancel-in", "phone-cancel-out").await;
    let device_id = live_device(&desktop);
    let mut rec = Recorder::new(&desktop.ep.clone());

    let dir = tempfile::tempdir().unwrap();
    let payload: Vec<u8> = (0..64 * 1024u32).map(|i| (i % 253) as u8).collect();
    let sha = sha256_hex(&payload);
    let stream_id = 7005u64;

    peer.send_envelope(&begin_frame_from(
        stream_id,
        "cut.bin",
        &payload,
        8 * 1024,
        &sha,
    ))
    .await
    .expect("begin");
    let events = rec.wait_for(|e| has_offer(e, Some(7005))).await;
    let begin = offered_from(&events);

    let ep = desktop.ep.clone();
    let id = device_id.clone();
    let dest = dir.path().join("cut.bin");
    let receive = tokio::spawn(async move { desktop_receives(ep, id, begin, dest).await });
    // Two chunks of eight, then the sender gives up.
    assert!(
        peer_stream_after_answer(&mut peer, stream_id, &payload, 8 * 1024, None, Some(2)).await
    );
    let (received, _) = receive.await.unwrap();
    let err = received.unwrap_err();
    assert!(
        matches!(err, udb_net::NetError::Denied(_)),
        "a cancellation must read as a refusal, got {err:?}"
    );
    let names: Vec<String> = dir
        .path()
        .read_dir()
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        names.is_empty(),
        "a cancelled transfer must publish nothing: {names:?}"
    );
    assert_eq!(desktop.state_of(&device_id), Some(DeviceState::Connected));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn heartbeats_are_answered_while_an_incoming_file_arrives() {
    let (desktop, mut peer) = paired_raw_peer("desk-hb-in", "phone-hb-out").await;
    let device_id = live_device(&desktop);
    let mut rec = Recorder::new(&desktop.ep.clone());

    let dir = tempfile::tempdir().unwrap();
    // Sixteen chunks: long enough that a heartbeat cycle lands in the middle.
    let payload: Vec<u8> = (0..16 * 64 * 1024u32).map(|i| (i % 251) as u8).collect();
    let sha = sha256_hex(&payload);
    let stream_id = 7006u64;

    peer.send_envelope(&begin_frame_from(
        stream_id,
        "beat.bin",
        &payload,
        64 * 1024,
        &sha,
    ))
    .await
    .expect("begin");
    let events = rec.wait_for(|e| has_offer(e, Some(7006))).await;
    let begin = offered_from(&events);

    let ep = desktop.ep.clone();
    let id = device_id.clone();
    let dest = dir.path().join("beat.bin");
    let receive = tokio::spawn(async move { desktop_receives(ep, id, begin, dest).await });

    assert!(wait_for_accept(&mut peer).await, "the desktop must accept");
    let mut pongs = 0usize;
    let mut offset = 0usize;
    let mut seq = 0u64;
    while offset < payload.len() {
        let end = (offset + 64 * 1024).min(payload.len());
        let last = end == payload.len();
        peer.send_chunk(&Chunk::new(
            stream_id,
            seq,
            offset as u64,
            payload[offset..end].to_vec(),
            last,
        ))
        .await
        .expect("chunk");
        offset = end;
        seq += 1;
        // Ask the desktop to prove it is still answering heartbeats while the
        // file is in flight, and wait for the pong before sending the next chunk.
        peer.send_envelope(&Envelope::new(
            MessageType::Ping,
            format!("hb-{seq}"),
            0,
            serde_json::json!({}),
        ))
        .await
        .expect("ping");
        loop {
            let answer = peer_next(&mut peer).await;
            if answer.kind == MessageType::Pong {
                pongs += 1;
                break;
            }
        }
    }
    peer.send_envelope(&complete_frame(stream_id, &sha))
        .await
        .expect("complete");
    let result = peer_read_result(&mut peer, stream_id).await;
    assert!(
        result.verified,
        "interleaved heartbeats must not corrupt the transfer"
    );
    assert!(
        pongs >= 3,
        "the desktop must have answered heartbeats throughout, got {pongs}"
    );

    let (received, _) = receive.await.unwrap();
    let received = received.expect("transfer must verify");
    assert_eq!(received.sha256, sha);
    assert_eq!(std::fs::read(&received.path).unwrap(), payload);
    assert_eq!(desktop.state_of(&device_id), Some(DeviceState::Connected));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_incoming_receiver_at_a_time_and_the_queue_returns_afterwards() {
    let (desktop, mut peer) = paired_raw_peer("desk-excl", "phone-excl").await;
    let device_id = live_device(&desktop);

    let first = desktop.ep.transfer_receiver(&device_id).await;
    assert!(
        first.is_some(),
        "the first receiver claims the conversation"
    );
    assert!(
        desktop.ep.transfer_receiver(&device_id).await.is_none(),
        "a second receiver must not split one transfer conversation"
    );
    assert!(
        desktop.ep.transfer_io(&device_id).await.is_none(),
        "the outbound seam cannot be taken while an incoming transfer owns it"
    );
    drop(first);

    // Released: the seam is available again, and so is the M0 data consumer,
    // which is what lets the next transfer - in either direction - run.
    assert!(desktop.ep.transfer_receiver(&device_id).await.is_some());
    let dir = tempfile::tempdir().unwrap();
    let payload = b"after release".to_vec();
    let sha = sha256_hex(&payload);
    let mut rec = Recorder::new(&desktop.ep.clone());
    peer.send_envelope(&begin_frame_from(7007, "after.bin", &payload, 4096, &sha))
        .await
        .expect("begin");
    let events = rec.wait_for(|e| has_offer(e, Some(7007))).await;
    let begin = offered_from(&events);
    let ep = desktop.ep.clone();
    let id = device_id.clone();
    let dest = dir.path().join("after.bin");
    let receive = tokio::spawn(async move { desktop_receives(ep, id, begin, dest).await });
    assert!(peer_stream_after_answer(&mut peer, 7007, &payload, 4096, None, None).await);
    peer_read_result(&mut peer, 7007).await;
    assert_eq!(receive.await.unwrap().0.unwrap().sha256, sha);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_windows_to_android_direction_still_works_after_an_incoming_transfer() {
    // The M1 regression that matters: an incoming file must not consume, strand
    // or reorder the session that the outbound direction also uses.
    let (desktop, mut peer) = paired_raw_peer("desk-both", "phone-both").await;
    let device_id = live_device(&desktop);
    let mut rec = Recorder::new(&desktop.ep.clone());

    let dir = tempfile::tempdir().unwrap();
    let incoming: Vec<u8> = (0..32 * 1024u32).map(|i| (i % 101) as u8).collect();
    let sha_in = sha256_hex(&incoming);
    peer.send_envelope(&begin_frame_from(
        7008,
        "inbound.bin",
        &incoming,
        8 * 1024,
        &sha_in,
    ))
    .await
    .expect("begin");
    let events = rec.wait_for(|e| has_offer(e, Some(7008))).await;
    let begin = offered_from(&events);
    let ep = desktop.ep.clone();
    let id = device_id.clone();
    let dest = dir.path().join("inbound.bin");
    let receive = tokio::spawn(async move { desktop_receives(ep, id, begin, dest).await });
    assert!(peer_stream_after_answer(&mut peer, 7008, &incoming, 8 * 1024, None, None).await);
    peer_read_result(&mut peer, 7008).await;
    receive.await.unwrap().0.expect("incoming transfer");

    // Now the M1 direction on the very same session. The peer receives.
    let payload: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    let src = dir.path().join("outbound.bin");
    std::fs::write(&src, &payload).unwrap();
    let (sha, size, arrived) = one_transfer(&desktop, &mut peer, src, 7009).await;
    assert_eq!(sha, sha256_hex(&payload));
    assert_eq!(size, payload.len() as u64);
    assert_eq!(arrived, size);
    assert_eq!(
        desktop.state_of(&device_id),
        Some(DeviceState::Connected),
        "both directions on one session must leave it standing"
    );
}

/// T-10 — the test this whole milestone exists to make possible.
///
/// `forward_reply` hands every control frame that is not a heartbeat to the
/// session's reply queue, and the transfer's own catch-all answers anything it does
/// not recognise with `Err(Denied("unexpected … in the middle of a transfer"))`
/// (transfer.rs:2862). Before M6 routed clipboard separately, a peer pushing a
/// clipboard item during a file transfer failed that transfer. A clipboard feature
/// that costs a shipped one is not a feature.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_clipboard_push_during_a_transfer_does_not_disturb_the_transfer() {
    let (desktop, mut peer) = paired_raw_peer("desk-clip-during", "phone-clip-out").await;
    let device_id = live_device(&desktop);
    let mut rec = Recorder::new(&desktop.ep.clone());

    let dir = tempfile::tempdir().unwrap();
    let payload: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let sha = sha256_hex(&payload);
    let stream_id = 9101u64;

    peer.send_envelope(&begin_frame_from(
        stream_id,
        "clip-during.bin",
        &payload,
        64 * 1024,
        &sha,
    ))
        .await
        .expect("begin");
    let events = rec.wait_for(|e| has_offer(e, None)).await;
    let begin = offered_from(&events);

    let ep = desktop.ep.clone();
    let id = device_id.clone();
    let dest = dir.path().join("clip-during.bin");
    let receive = tokio::spawn(async move { desktop_receives(ep, id, begin, dest).await });

    // Mid-conversation, while the receiving task holds this session's queue, the
    // peer pushes a clipboard item. It has to go out *before* the file's frames:
    // both kinds share one ordered socket, so a push made after `transfer_complete`
    // would be read after the transfer had already ended and would prove nothing
    // about the seam. Sent here, it is the next frame the transfer's reader meets.
    let clip = clip_payload("copied while a file was moving");
    peer.send_envelope(&clipboard_set_frame(&clip))
        .await
        .expect("clipboard push");

    let accepted =
        peer_stream_after_answer(&mut peer, stream_id, &payload, 64 * 1024, None, None).await;
    assert!(accepted, "the desktop must have accepted");

    let got = rec.wait_for(|e| has_clipboard(e, clip.rev)).await;
    let (from, rev, clip_sha, bytes, sensitive) = clipboard_from(&got);
    assert_eq!(rev, clip.rev);
    assert_eq!(from, device_id, "the event must name the peer that sent it");
    assert_eq!(bytes, clip.text.len() as u64);
    assert_eq!(clip_sha, sha256_hex(clip.text.as_bytes()));
    assert!(!sensitive, "the sender's own marking must cross the wire");

    let result = peer_read_result(&mut peer, stream_id).await;
    assert!(
        result.verified,
        "the clipboard push must not break the transfer: {result:?}"
    );
    assert_eq!(result.actual_sha256, sha);
    let (received_file, high_water) = receive.await.unwrap();
    let file = received_file.expect("the transfer must still verify");
    assert_eq!(file.sha256, sha);
    assert_eq!(high_water, payload.len() as u64);
    assert_eq!(
        desktop.state_of(&device_id),
        Some(DeviceState::Connected),
        "a clipboard push during a transfer must not disturb the session either"
    );
}

/// T-04 — an item with nowhere to go is counted and said, never swallowed.
/// `forward_reply` used to end at `None => return`, which is exactly the silent
/// queue-of-one that made a paired device look like it was ignoring a transfer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unrouted_clipboard_item_is_counted_not_silent() {
    let (desktop, mut peer) = paired_raw_peer("desk-clip-nosub", "phone-clip-nosub").await;
    let device_id = live_device(&desktop);
    // Deliberately no Recorder here: this is the case where the application is not
    // listening, which is the only case the counter exists for.
    let text = "nobody is listening";
    peer.send_envelope(&clipboard_set_frame(&clip_payload(text)))
        .await
        .unwrap();

    let counted = wait_until(
        || desktop.ep.unrouted_clipboard(&device_id) == 1,
        10,
    )
    .await;
    assert!(
        counted,
        "a dropped clipboard item must leave a trace behind, got {}",
        desktop.ep.unrouted_clipboard(&device_id)
    );
    assert_eq!(
        1,
        desktop.ep.unrouted_clipboard(&device_id),
        "one push, one count"
    );
    assert_eq!(
        desktop.state_of(&device_id),
        Some(DeviceState::Connected),
        "a clipboard item nobody wanted must not cost the session"
    );
}

/// Finding A — the digest field is not somewhere a peer can write.
///
/// `clip_log_line` has no text parameter, and that is how the milestone's
/// invariant — content never appears in a log line — is enforced. But the
/// invariant is only as strong as the fields it covers, and `sha256` is a field
/// the peer types: it reaches the formatter, and it reaches the event the UI
/// will later render. So a claim that is not a digest — a newline and a second
/// forged line, an escape sequence, or text that simply looks like clipboard
/// content — defeats the rule through the one field whose declared purpose is
/// integrity metadata. A SHA-256 hex digest is exactly 64 hex characters, and
/// anything else is refused before it is logged or emitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_digest_claim_that_is_not_a_digest_is_refused_and_never_echoed() {
    let (desktop, mut peer) = paired_raw_peer("desk-clip-badsha", "phone-clip-badsha").await;
    let device_id = live_device(&desktop);
    let mut rec = Recorder::new(&desktop.ep.clone());

    let injected = "\nudb-clip ts=0 sid=fake peer=fake ev=received sha=hunter2-my-card-pin";
    let hostile = udb_proto::messages::ClipboardSetPayload {
        sha256: injected.to_string(),
        ..clip_payload("text that belongs to somebody else")
    };
    peer.send_envelope(&clipboard_set_frame(&hostile))
        .await
        .expect("send");

    let seen = rec.wait_within(Duration::from_millis(600)).await;
    assert!(
        !seen
            .iter()
            .any(|e| matches!(e, RuntimeEvent::ClipboardReceived { .. })),
        "a payload whose digest claim is not a digest must produce no event at all: {seen:?}"
    );

    // And nothing of it reached a log line either. Asserted against the code that
    // writes the line rather than against a copy of its format string: this is the
    // half that would silently stop being true the moment a fourth field joined the
    // line, if the expectation were written out here instead.
    let udb_net::clipboard::ClipReceive::Refused { line } =
        udb_net::clipboard::classify_clip_receive(1, "sess-fa", &device_id, &hostile)
    else {
        panic!("a payload whose digest claim is prose must be refused, not published");
    };
    assert!(
        !line.contains(injected) && !line.contains("hunter2-my-card-pin"),
        "the refusal must not echo the offending value: {line}"
    );
    assert!(
        !line.contains('\n'),
        "one payload must never become two log lines: {line:?}"
    );
    assert!(
        line.contains("ev=refused") && line.contains("reason=bad_digest") && line.contains("sha=-"),
        "the refusal says which gate fired and keeps the digest slot empty: {line}"
    );

    // The gate is about the shape of the claim, not about the feature: a real
    // digest on the next item still publishes, on the session this one just
    // refused to disturb.
    let text = "copied after the refusal";
    let honest = udb_proto::messages::ClipboardSetPayload {
        rev: 2,
        ..clip_payload(text)
    };
    peer.send_envelope(&clipboard_set_frame(&honest))
        .await
        .expect("send honest");
    let got = rec.wait_for(|e| has_clipboard(e, 2)).await;
    assert!(
        has_clipboard(&got, 2),
        "a well-formed claim after a bad one is still a claim: {got:?}"
    );
    let (_, rev, sha, bytes, _) = clipboard_from(&got);
    assert_eq!(2, rev);
    assert_eq!(
        sha256_hex(text.as_bytes()),
        sha,
        "the event carries the peer's claim, which is a digest because that is the \
         only shape that was let through"
    );
    assert_eq!(text.len() as u64, bytes);
    assert_eq!(
        Some(DeviceState::Connected),
        desktop.state_of(&device_id),
        "a refusal must not cost the session either"
    );
}

/// A payload whose revision or bytes exceeds the signed 64-bit range (or has wrong
/// field types) is refused as malformed by `parse_clipboard_receive` on both platforms
/// and emits no runtime event, keeping parity with Kotlin's parser.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_malformed_clipboard_payload_is_refused_and_emits_no_event() {
    let (desktop, mut peer) = paired_raw_peer("desk-clip-malformed", "phone-clip-malformed").await;
    let device_id = live_device(&desktop);
    let mut rec = Recorder::new(&desktop.ep.clone());

    // Payload with rev exceeding signed 64-bit max
    let malformed_env = Envelope::new(
        MessageType::ClipboardSet,
        "clip-bad-rev-1".to_string(),
        0,
        serde_json::json!({
            "rev": 9223372036854776000u64,
            "kind": "text",
            "text": "hi",
            "sha256": "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4",
            "bytes": 2,
            "sensitive": false,
        }),
    );
    peer.send_envelope(&malformed_env).await.expect("send bad rev");

    let seen = rec.wait_within(Duration::from_millis(600)).await;
    assert!(
        !seen
            .iter()
            .any(|e| matches!(e, RuntimeEvent::ClipboardReceived { .. })),
        "a malformed payload must produce no event at all: {seen:?}"
    );

    // Well-formed item afterwards succeeds and session survives
    let text = "valid after malformed";
    let honest = udb_proto::messages::ClipboardSetPayload {
        rev: 1,
        ..clip_payload(text)
    };
    peer.send_envelope(&clipboard_set_frame(&honest))
        .await
        .expect("send honest");
    let got = rec.wait_for(|e| has_clipboard(e, 1)).await;
    assert!(has_clipboard(&got, 1));
    let taken = desktop
        .ep
        .take_clipboard(&device_id)
        .expect("take_clipboard returns the payload");
    assert_eq!(taken.text, text);
    assert_eq!(
        None,
        desktop.ep.take_clipboard(&device_id),
        "second take_clipboard yields None"
    );
    assert_eq!(
        Some(DeviceState::Connected),
        desktop.state_of(&device_id),
        "refusing a malformed payload must preserve the session"
    );
}

/// T-05 — sending to a peer that is not connected fails loudly, and does not queue.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sending_a_clipboard_to_an_absent_peer_is_refused() {
    let desktop = Node::started("desk-clip-absent", Platform::Windows, "127.0.0.1").await;
    let p = clip_payload("hi");
    let absent = desktop.ep.send_clipboard("no-such-device", &p).unwrap_err();
    // A device with no record fails the capability gate first, and that is the
    // honest reason to report here. The session-lookup refusal is a different
    // branch, covered by a_capable_peer_whose_session_dropped_is_refused_for_the_session.
    assert!(
        absent.to_string().contains("does not support clipboard sync"),
        "{absent}"
    );

    // The bound is refused before the peer is even looked up, so a caller is told
    // "too big" rather than "not connected" for an item that would never have been
    // queued either way. `no-such-device` would fail the capability gate; it does
    // not get the chance.
    let over = udb_proto::messages::ClipboardSetPayload {
        bytes: udb_net::CLIPBOARD_TEXT_MAX + 1,
        ..clip_payload("hi")
    };
    let err = desktop
        .ep
        .send_clipboard("no-such-device", &over)
        .expect_err("an over-bound claim must not reach the queue");
    assert!(err.to_string().contains("bound"), "{err}");

    // And the text itself is measured, not just the number beside it: a payload
    // that claims two bytes while carrying seventy thousand of them must be an
    // application refusal here, never a frame over `MAX_CONTROL_FRAME` that ends
    // the session it was sent on.
    let lied = udb_proto::messages::ClipboardSetPayload {
        text: "x".repeat(70_000),
        ..clip_payload("hi")
    };
    let err = desktop
        .ep
        .send_clipboard("no-such-device", &lied)
        .expect_err("a claim that disagrees with its own body must be refused");
    assert!(err.to_string().contains("bound"), "{err}");
}

/// The refusal the absent-peer test above cannot reach: a peer that IS paired and
/// DOES advertise clipboard, whose session has since dropped. The capability gate
/// passes for it, so this is the only test that exercises the session lookup —
/// and it must say "no live session", not "does not support clipboard sync".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_capable_peer_whose_session_dropped_is_refused_for_the_session() {
    let caps = ["pairing", "clipboard", "files"];
    let desktop =
        Node::started_with("desk-clip-drop", Platform::Windows, "127.0.0.1", &caps).await;
    let phone =
        Node::started_with("phone-clip-drop", Platform::Android, "127.0.0.1", &caps).await;
    let offer = desktop.ep.start_pairing_offer(120).expect("offer");
    let d = desktop.ep.clone();
    let approver = tokio::spawn(async move { approve_when_pending(&d).await });
    let _peer = raw_pair_and_keep_socket(&phone, &offer).await;
    approver.await.unwrap();
    assert!(
        wait_until(
            || desktop.state_of(&phone.device_id) == Some(DeviceState::Connected),
            15,
        )
        .await,
        "the session must be live before it can drop"
    );

    desktop.ep.disconnect(&phone.device_id);
    assert!(
        wait_until(
            || desktop.state_of(&phone.device_id) != Some(DeviceState::Connected),
            15,
        )
        .await,
        "the session must actually be gone, not merely marked"
    );

    let err = desktop
        .ep
        .send_clipboard(&phone.device_id, &clip_payload("after the drop"))
        .expect_err("a dropped session must not accept a clipboard item");
    assert!(
        err.to_string().contains("no live session"),
        "the refusal must name the session, not the capability: {err}"
    );
}

/// T-11 — `clipboard_get` has been declared since the protocol was written and is
/// still inert. Asserted, so a future pull request that means to use it has to
/// change this test on purpose rather than by accident.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_clipboard_get_changes_nothing() {
    let (desktop, mut peer) = paired_raw_peer("desk-clip-get", "phone-clip-get").await;
    let device_id = live_device(&desktop);
    let mut rec = Recorder::new(&desktop.ep.clone());
    peer.send_envelope(&Envelope::new(
        MessageType::ClipboardGet,
        "g1",
        0,
        serde_json::json!({}),
    ))
    .await
    .unwrap();

    let seen = rec.wait_within(Duration::from_millis(400)).await;
    assert!(
        !seen
            .iter()
            .any(|e| matches!(e, RuntimeEvent::ClipboardReceived { .. })),
        "a pull request must not be answered with content nobody authorised"
    );
    assert_eq!(
        Some(DeviceState::Connected),
        desktop.state_of(&device_id),
        "an unimplemented kind must not end the session either"
    );
}

/// T-07, the negative half — a peer that never advertised `clipboard` is refused,
/// by name, before anything is put on the wire.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_without_the_capability_is_not_sent_a_clipboard() {
    let (desktop, _peer) = paired_raw_peer("desk-clip-cap-off", "phone-clip-cap-off").await;
    let device_id = live_device(&desktop);
    let p = clip_payload("x");
    let err = desktop
        .ep
        .send_clipboard(&device_id, &p)
        .expect_err("the test peer advertises only `pairing`");
    let msg = err.to_string();
    assert!(
        msg.contains("clipboard") && msg.contains("does not support"),
        "the refusal must name the capability it wanted, and not be any of the \
         other refusals this function can make: {msg}"
    );
}

/// T-07, the positive half — and this is the half that makes the one above mean
/// anything. `Node::started` gives every test node `["pairing"]`, so a test that
/// only checked the default node would be comparing `false == false`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_that_advertised_clipboard_is_sent_one() {
    let caps = ["pairing", "clipboard", "files"];
    let desktop =
        Node::started_with("desk-clip-cap-on", Platform::Windows, "127.0.0.1", &caps).await;
    let phone =
        Node::started_with("phone-clip-cap-on", Platform::Android, "127.0.0.1", &caps).await;
    let offer = desktop.ep.start_pairing_offer(120).expect("offer");
    let d = desktop.ep.clone();
    let approver = tokio::spawn(async move { approve_when_pending(&d).await });
    let mut peer = raw_pair_and_keep_socket(&phone, &offer).await;
    approver.await.unwrap();
    let live = wait_until(
        || desktop.state_of(&phone.device_id) == Some(DeviceState::Connected),
        15,
    )
    .await;
    assert!(live, "the session must be live before a send");

    // The capability the desktop reads back is the one the *phone* named on its own
    // authenticated session, not anything this side assumed about it.
    let text = "sent to a capable peer";
    desktop
        .ep
        .send_clipboard(&phone.device_id, &clip_payload(text))
        .expect("a peer that advertised clipboard is sent one");

    // And it really arrived, as a clipboard_set and not as something else.
    let got = peer_next_clipboard(&mut peer).await;
    assert_eq!(MessageType::ClipboardSet, got.kind);
    assert_eq!(
        text,
        got.payload["text"].as_str().expect("the payload carries the text"),
        "the item must cross the wire whole - the rule is that it never reaches a \
         log, an event or the disk, not that it never reaches the peer"
    );
    assert_eq!(
        sha256_hex(text.as_bytes()),
        got.payload["sha256"].as_str().expect("and its digest"),
        "the digest must be the one the sync rules were given, computed here"
    );
    assert_eq!(
        Some(DeviceState::Connected),
        desktop.state_of(&phone.device_id),
        "a clipboard send is ordinary traffic on the session it shares with transfers"
    );
}

/// The next clipboard frame the desktop puts on the wire, answering the heartbeats
/// that share the socket with it. `peer_next` on its own cannot be used here: the
/// serving task pings the moment its loop starts, so a ping is routinely queued in
/// front of the first frame a test asks for.
async fn peer_next_clipboard(peer: &mut PeerSession) -> Envelope {
    loop {
        let env = peer_next(peer).await;
        match env.kind {
            MessageType::Ping => pong_back(peer, env.id.clone()).await,
            MessageType::Pong => {}
            _ => return env,
        }
    }
}

/// Revoking or forgetting a device must prune its clipboard grant from the settings table,
/// while leaving other peers' grants and the global switch untouched.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoking_or_forgetting_a_device_deletes_its_clipboard_grants() {
    let (desktop, _peer) = paired_raw_peer("desk-grant-clean", "phone-grant-clean").await;
    let device_id = live_device(&desktop);
    let other_device = "other-device-test-id";

    // Seed settings: global switch, the peer's grant, and another peer's grant
    {
        let store = desktop.store.lock().unwrap();
        store.set_setting("clipboard_enabled", "1", 1_700_000_000).unwrap();
        store
            .set_setting(&format!("clipboard_sync:{device_id}"), "1", 1_700_000_001)
            .unwrap();
        store
            .set_setting(&format!("clipboard_sync:{other_device}"), "1", 1_700_000_002)
            .unwrap();
        assert_eq!(Some("1".to_string()), store.setting("clipboard_enabled").unwrap());
        assert_eq!(Some("1".to_string()), store.setting(&format!("clipboard_sync:{device_id}")).unwrap());
        assert_eq!(Some("1".to_string()), store.setting(&format!("clipboard_sync:{other_device}")).unwrap());
    }

    // Revoke the primary device: its grant must disappear, other grants & global switch remain
    desktop.ep.revoke(&device_id).expect("revoke succeeds");
    {
        let store = desktop.store.lock().unwrap();
        assert_eq!(
            None,
            store.setting(&format!("clipboard_sync:{device_id}")).unwrap(),
            "device grant must be deleted upon revocation"
        );
        assert_eq!(
            Some("1".to_string()),
            store.setting(&format!("clipboard_sync:{other_device}")).unwrap(),
            "unrelated peer grant must remain"
        );
        assert_eq!(
            Some("1".to_string()),
            store.setting("clipboard_enabled").unwrap(),
            "global switch must remain"
        );
    }

    // Forget the other device: its grant must disappear, global switch remains
    desktop.ep.forget(other_device).expect("forget succeeds");
    {
        let store = desktop.store.lock().unwrap();
        assert_eq!(
            None,
            store.setting(&format!("clipboard_sync:{other_device}")).unwrap(),
            "device grant must be deleted upon forget"
        );
        assert_eq!(
            Some("1".to_string()),
            store.setting("clipboard_enabled").unwrap(),
            "global switch must remain"
        );
    }
}

// ---------- M7: notifications on the same session a transfer is using ----------

fn notify_push_frame(p: &udb_proto::messages::NotifyPushPayload) -> Envelope {
    Envelope::new(
        MessageType::NotifyPush,
        p.id.clone(),
        p.posted_at,
        serde_json::to_value(p).unwrap(),
    )
}

fn has_notification(events: &[RuntimeEvent], id: &str) -> bool {
    events.iter().any(|e| {
        matches!(e, RuntimeEvent::NotificationReceived { id: i, .. } if i == id)
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_notification_push_during_a_transfer_does_not_disturb_the_transfer() {
    let (desktop, mut peer) = paired_raw_peer("desk-notif-during", "phone-notif-out").await;
    let device_id = live_device(&desktop);
    let mut rec = Recorder::new(&desktop.ep.clone());

    let dir = tempfile::tempdir().unwrap();
    let payload: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let sha = sha256_hex(&payload);
    let stream_id = 9201u64;

    peer.send_envelope(&begin_frame_from(
        stream_id,
        "notif-during.bin",
        &payload,
        64 * 1024,
        &sha,
    ))
        .await
        .expect("begin");
    let events = rec.wait_for(|e| has_offer(e, None)).await;
    let begin = offered_from(&events);

    let ep = desktop.ep.clone();
    let id = device_id.clone();
    let dest = dir.path().join("notif-during.bin");
    let receive = tokio::spawn(async move { desktop_receives(ep, id, begin, dest).await });

    // Mid-conversation, while the receiving task holds this session's queue, the peer pushes a notification.
    let notif = udb_proto::messages::NotifyPushPayload {
        id: "notif-transfer-1.100.1".into(),
        key_hash: "1234567890abcdef".into(),
        generation: 1,
        pkg: "com.example.chat".into(),
        app_name: "ChatApp".into(),
        title: "Bob".into(),
        text: "Important message while file sends".into(),
        sub_text: None,
        posted_at: 100,
        category: Some("msg".into()),
        is_clearable: true,
        is_ongoing: false,
        actions: Vec::new(),
        icon_png_b64: None,
    };
    peer.send_envelope(&notify_push_frame(&notif))
        .await
        .expect("notification push");

    let accepted =
        peer_stream_after_answer(&mut peer, stream_id, &payload, 64 * 1024, None, None).await;
    assert!(accepted, "the desktop must have accepted");

    let got = rec.wait_for(|e| has_notification(e, &notif.id)).await;
    let notif_ev = got
        .iter()
        .find(|e| matches!(e, RuntimeEvent::NotificationReceived { id, .. } if id == &notif.id))
        .expect("notification event");
    if let RuntimeEvent::NotificationReceived {
        device_id: from,
        pkg,
        app_name,
        ..
    } = notif_ev
    {
        assert_eq!(from, &device_id);
        assert_eq!(pkg, "com.example.chat");
        assert_eq!(app_name, "ChatApp");
    }

    // Verify it was queued and can be popped
    let queued = desktop.ep.pop_notification(&device_id).expect("queued notification");
    assert_eq!(queued.id, notif.id);
    assert_eq!(queued.title, "Bob");
    assert_eq!(queued.text, "Important message while file sends");

    let result = peer_read_result(&mut peer, stream_id).await;
    assert!(
        result.verified,
        "the notification push must not break the transfer: {result:?}"
    );
    assert_eq!(result.actual_sha256, sha);
    let (received_file, high_water) = receive.await.unwrap();
    let file = received_file.expect("the transfer must still verify");
    assert_eq!(file.sha256, sha);
    assert_eq!(high_water, payload.len() as u64);
    assert_eq!(
        desktop.state_of(&device_id),
        Some(DeviceState::Connected),
        "a notification push during a transfer must not disturb the session"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_oversized_notification_frame_is_dropped_by_wire_gate_without_session_drop() {
    let (desktop, mut peer) = paired_raw_peer("desk-notif-gate", "phone-notif-gate").await;
    let device_id = live_device(&desktop);

    // Create a payload that will serialize to > 65,536 bytes
    let huge_val = serde_json::json!({
        "id": "notif-huge",
        "key_hash": "1234567890abcdef",
        "generation": 1,
        "pkg": "com.example.huge",
        "app_name": "Huge",
        "title": "Huge",
        "text": "x".repeat(70_000),
        "posted_at": 100,
        "is_clearable": true,
        "is_ongoing": false,
        "actions": []
    });
    let env = Envelope::new(MessageType::NotifyPush, "notif-huge", 100, huge_val);
    assert!(serde_json::to_vec(&env).unwrap().len() > 65536);

    peer.send_envelope(&env).await.expect("send oversized");

    // Sleep briefly to allow frame processing
    tokio::time::sleep(Duration::from_millis(200)).await;

    // Verify session remains connected (fail-closed wire gate does not panic or kill socket)
    assert_eq!(
        desktop.state_of(&device_id),
        Some(DeviceState::Connected),
        "oversized notification frame drop must preserve TLS session liveness"
    );
    assert_eq!(desktop.ep.pop_notification(&device_id), None);
}
