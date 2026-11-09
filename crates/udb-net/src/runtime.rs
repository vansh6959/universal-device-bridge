//! Connection runtime: the accept loop, session authentication for already
//! paired devices, heartbeats and the device state machine.
//!
//! `Connected` here means all four of: a socket exists, the TLS handshake
//! verified against a stored pin, the peer's Ed25519 identity authenticated on
//! that channel, and the heartbeat is live. Discovery alone never moves a device
//! past `Available`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use udb_core::identity::KeyPair;
use udb_core::store::{Store, TrustStatus};
use udb_proto::messages::{AuthFailurePayload, HelloOkPayload, HelloPayload, IdentityAuthPayload};
use udb_proto::pairing::binding_blob;
use udb_proto::{Envelope, MessageType, PROTOCOL_VERSION};

use crate::error::{NetError, Result};
use crate::pair::auth_failure_envelope;
use crate::session::Session;

/// How often an idle session pings.
pub const HEARTBEAT_INTERVAL_MS: u64 = 5_000;
/// No reply within this window means the peer is gone.
pub const HEARTBEAT_TIMEOUT_MS: u64 = 20_000;
/// A pairing run that stalls is abandoned after this.
pub const PAIRING_TIMEOUT_MS: u64 = 90_000;
/// Port advertised by mDNS and listened on by default.
pub const DEFAULT_PORT: u16 = 53120;

/// The only states the UI may show. Serialized as snake_case for both apps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceState {
    /// Known device, no route to it.
    Offline,
    /// A browse is in flight.
    Discovering,
    /// Seen on the LAN and reachable, but not paired.
    Available,
    /// A pairing run is in progress on this side.
    Pairing,
    /// Pairing crypto succeeded and we are waiting for the local user.
    AwaitingApproval,
    /// Both users approved; identity binding is being verified.
    Authenticating,
    /// Socket + pinned TLS + identity binding + live heartbeat.
    Connected,
    /// Was connected, retrying against a known pin.
    Reconnecting,
    /// A connection attempt failed; the reason is carried separately.
    ConnectionFailed,
    /// Pairing was never completed, or trust was revoked.
    Unpaired,
}

impl DeviceState {
    /// Only ever true for a fully authenticated, live session.
    pub fn is_connected(self) -> bool {
        self == DeviceState::Connected
    }

    pub fn label(self) -> &'static str {
        match self {
            DeviceState::Offline => "Offline",
            DeviceState::Discovering => "Discovering",
            DeviceState::Available => "Available",
            DeviceState::Pairing => "Pairing",
            DeviceState::AwaitingApproval => "Awaiting approval",
            DeviceState::Authenticating => "Authenticating",
            DeviceState::Connected => "Connected",
            DeviceState::Reconnecting => "Reconnecting",
            DeviceState::ConnectionFailed => "Connection failed",
            DeviceState::Unpaired => "Not paired",
        }
    }
}

/// Everything the UI shows about one device, derived only from real state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceView {
    pub device_id: String,
    pub name: String,
    pub platform: String,
    pub state: DeviceState,
    pub endpoint: Option<String>,
    pub last_seen: i64,
    pub last_connected_at: i64,
    pub capabilities: Vec<String>,
    pub protocol_version: u16,
    /// Coarse reason for `ConnectionFailed` / `Unpaired`.
    pub note: Option<String>,
    /// A trusted record exists for this device. The UI partitions its lists on
    /// this fact, never on `state`: an unpaired device that is merely offline
    /// right now is not a paired one, and showing it in both lists at once is
    /// how a single device ends up reading `Connected` and `Offline` together.
    pub paired: bool,
}

/// The five outcomes a user can act on, derived from a coarse pairing code.
/// Kept here so every app surfaces the same wording for the same failure, and
/// so an unrecognised code is never quietly relabelled as something benign.
pub mod pairing_failure {
    /// The pairing was refused by a user, or consent never arrived.
    pub const REJECTED: &str = "pairing_rejected";
    /// The peer's identity, pin or key confirmation did not check out.
    pub const IDENTITY: &str = "identity_verification_failed";
    /// The peer speaks a version or frame order this side cannot follow.
    pub const PROTOCOL: &str = "protocol_incompatibility";
    /// The socket died or the peer stopped answering.
    pub const CONNECTION: &str = "connection_lost";
    /// Something failed in this application, not on the wire or in the peer.
    pub const INTERNAL: &str = "internal_application_error";

    pub fn category(code: &str) -> &'static str {
        match code {
            "peer_rejected" | "rejected_locally" | "consent_timeout" | "peer_auth_failure" => {
                REJECTED
            }
            "pin_mismatch" | "identity_mismatch" | "bad_identity" | "auth_failure"
            | "transcript_mismatch" => IDENTITY,
            "version_mismatch" | "invalid_transition" | "unexpected_first_frame" => PROTOCOL,
            "timeout" | "connection_lost" | "peer_disconnected" => CONNECTION,
            _ => INTERNAL,
        }
    }
}

/// Runtime events surfaced to the apps.
#[derive(Debug, Clone)]
pub enum RuntimeEvent {
    DeviceChanged(DeviceView),
    DeviceRemoved { device_id: String },
    PairingRequested { peer: crate::pair::PeerInfo },
    AuthFailure { device_id: Option<String>, code: String },
    /// A pairing run this side refused or could not finish. Carries only coarse,
    /// non-secret facts: which pairing session, which phase, which inbound frame,
    /// and a code. Never the pairing secret, key material or certificate bytes.
    PairingFailed {
        session_id: String,
        /// Set once the peer's identity offer has been accepted, so the UI can
        /// close the right pending dialog. `None` before that.
        device_id: Option<String>,
        phase: String,
        message_type: String,
        code: String,
    },
    /// A peer wants to send this device a file. The metadata is the sender's claim,
    /// published so a human can judge it: nothing has been written and no byte has
    /// been asked for. The application must answer through
    /// [`crate::Endpoint::transfer_receiver`] before any data frame is accepted.
    TransferOffered {
        device_id: String,
        stream_id: u64,
        name: String,
        size: u64,
        chunk_size: u32,
        file_sha256: String,
        resume_from: u64,
    },
    /// The sender gave up on an offer or an in-flight file, so a pending decision can
    /// be taken off screen rather than left waiting for a file that will not come.
    TransferCancelled { device_id: String, stream_id: u64 },
    /// A peer's clipboard changed. The content is deliberately absent: the digest
    /// and the count are enough to show a row, decide a policy, and audit a
    /// decision, and the text never leaves the process that verified it.
    ClipboardReceived {
        device_id: String,
        rev: u64,
        sha256: String,
        bytes: u64,
        sensitive: bool,
    },
    /// A notification was received from a peer. Content (title, body, text) is
    /// absent to preserve zero plaintext logging/event leakage; the application
    /// accesses the payload directly from the endpoint's memory queue.
    NotificationReceived {
        device_id: String,
        id: String,
        key_hash: String,
        generation: u64,
        pkg: String,
        app_name: String,
    },
    /// A remote action (dismiss, inline reply, button click) was received from a peer.
    /// Reply text is absent from the event to enforce privacy invariants.
    NotificationActionReceived {
        device_id: String,
        notification_id: String,
        key_hash: String,
        generation: u64,
        action_type: String,
        action_id: Option<String>,
    },
}

/// Live session bookkeeping for one peer.
#[derive(Debug)]
pub struct LiveSession {
    /// The *peer's* device id, from this side's point of view.
    pub device_id: String,
    pub session_id: String,
    pub peer_nonce: Vec<u8>,
    pub own_nonce: Vec<u8>,
    pub last_seen_beat: Instant,
    pub since: Instant,
}

/// One session's lifecycle record, correlated across platforms by `session_id`.
///
/// Both apps emit the same event names with the same fields, so a Windows log
/// and an Android log for one pairing can be read side by side. Nothing here is
/// secret: ids, frame names, counters and wall-clock milliseconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionTrace {
    pub session_id: String,
    pub local_device_id: String,
    pub peer_device_id: String,
    /// `inbound` when this side accepted the socket, `outbound` when it dialed.
    pub direction: String,
    pub paired_at_ms: Option<u64>,
    pub registered_at_ms: Option<u64>,
    pub ready_sent_ms: Option<u64>,
    pub ready_recv_ms: Option<u64>,
    pub socket_open: bool,
    pub ping_sent: u64,
    pub ping_recv: u64,
    pub pong_sent: u64,
    pub pong_recv: u64,
    /// Inbound data chunks accepted into the session's bounded queue.
    pub data_recv: u64,
    /// Inbound data chunks refused (no consumer, oversized, or queue full).
    /// Counted so a loss is never silent.
    pub data_dropped: u64,
    pub last_in_ms: Option<u64>,
    pub last_out_ms: Option<u64>,
    /// When the last summary line was printed, so beats can be counted without
    /// one log line per heartbeat.
    pub last_summary_ms: u64,
    pub closed_at_ms: Option<u64>,
    pub close_reason: Option<String>,
    pub close_side: Option<String>,
}

impl SessionTrace {
    pub fn new(
        session_id: String,
        local_device_id: String,
        peer_device_id: String,
        direction: &str,
        now_ms: u64,
    ) -> Self {
        Self {
            session_id,
            local_device_id,
            peer_device_id,
            direction: direction.to_string(),
            paired_at_ms: Some(now_ms),
            registered_at_ms: None,
            ready_sent_ms: None,
            ready_recv_ms: None,
            socket_open: true,
            ping_sent: 0,
            ping_recv: 0,
            pong_sent: 0,
            pong_recv: 0,
            data_recv: 0,
            data_dropped: 0,
            last_in_ms: None,
            last_out_ms: None,
            last_summary_ms: 0,
            closed_at_ms: None,
            close_reason: None,
            close_side: None,
        }
    }

    /// The single-line form both platforms use. `sid=` first after the tag so the
    /// same session can be grepped out of two logs at once.
    pub fn line(&self, event: &str, now_ms: u64) -> String {
        let opt = |v: Option<u64>| v.map(|x| x.to_string()).unwrap_or_else(|| "-".into());
        format!(
            "udb-session ts={now_ms} sid={} peer={} local={} dir={} ev={event} \
             paired={} reg={} ready_sent={} ready_recv={} open={} \
             ping_sent={} ping_recv={} pong_sent={} pong_recv={} \
             data_recv={} data_dropped={} last_in={} last_out={} reason={}",
            self.session_id,
            self.peer_device_id,
            self.local_device_id,
            self.direction,
            opt(self.paired_at_ms),
            opt(self.registered_at_ms),
            opt(self.ready_sent_ms),
            opt(self.ready_recv_ms),
            self.socket_open,
            self.ping_sent,
            self.ping_recv,
            self.pong_sent,
            self.pong_recv,
            self.data_recv,
            self.data_dropped,
            opt(self.last_in_ms),
            opt(self.last_out_ms),
            self.close_reason.clone().unwrap_or_else(|| "-".into()),
        )
    }
}

/// Local identity material a runtime needs to speak.
pub struct LocalNode {
    pub name: String,
    pub platform: udb_proto::messages::Platform,
    pub keypair: Arc<KeyPair>,
    pub ca_cert_der: Vec<u8>,
    pub capabilities: Vec<String>,
    pub store: Arc<Mutex<Store>>,
}

impl LocalNode {
    pub fn identity_pubkey(&self) -> Vec<u8> {
        self.keypair.public_key()
    }

    pub fn device_id(&self) -> String {
        hex::encode(self.keypair.public_key())
    }
}

/// Exporter label used by every UDB channel binding in this build.
pub const CHANNEL_BINDING_LEN: usize = 32;

pub(crate) fn new_nonce() -> Vec<u8> {
    let mut n = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut n);
    n.to_vec()
}

fn sha256(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(a);
    h.update(b);
    h.update(c);
    h.update(d);
    h.finalize().into()
}

/// The blob a device signs to prove it owns its identity on *this* session.
/// Covers both nonces, the TLS channel binding and both identity keys, so it
/// cannot be replayed onto another connection or another session.
pub fn session_binding(
    own_pk: &[u8],
    peer_pk: &[u8],
    own_nonce: &[u8],
    peer_nonce: &[u8],
    channel_binding: &[u8],
    session_id: &str,
) -> [u8; 32] {
    let th = sha256(
        b"UDB/SESSION/v1\0",
        own_nonce,
        peer_nonce,
        channel_binding,
    );
    let mut transcript = Vec::with_capacity(32 + 128);
    transcript.extend_from_slice(&th);
    transcript.extend_from_slice(own_pk);
    transcript.extend_from_slice(peer_pk);
    let mut outer = [0u8; 32];
    outer.copy_from_slice(&Sha256::digest(&transcript));
    binding_blob(&outer, own_pk, peer_pk, session_id)
}

/// Server-side: authenticate a reconnecting peer on an established TLS session.
///
/// The peer must already be trusted in the store; its TLS certificate was
/// already validated by `client_config` pinning on the other end, and here we
/// bind its long-lived Ed25519 identity to this exact connection.
pub async fn accept_session<S>(
    node: &LocalNode,
    session: &mut Session<S>,
    channel_binding: &[u8],
    peer_pin_validated: bool,
) -> Result<LiveSession>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if !peer_pin_validated {
        return Err(NetError::PinMismatch);
    }
    let hello = session.next_envelope().await?;
    if hello.kind != MessageType::Hello || hello.v != PROTOCOL_VERSION {
        return Err(NetError::State("expected hello".into()));
    }
    let hello: HelloPayload = serde_json::from_value(hello.payload.clone())
        .map_err(|_| NetError::State("malformed hello".into()))?;
    // The peer's nonce travels base64 on the wire; the binding uses raw bytes.
    let peer_nonce = B64
        .decode(&hello.nonce)
        .map_err(|_| NetError::State("malformed nonce".into()))?;
    let store = node.store.lock().map_err(|_| NetError::State("store poisoned".into()))?;
    let device = store
        .get_device(&hello.device_id)
        .map_err(|_| NetError::Denied("device is not paired".into()))?;
    if device.trust_status != TrustStatus::Trusted {
        return Err(NetError::Denied("device is not trusted".into()));
    }
    drop(store);

    let own_nonce = new_nonce();
    let session_id = format!("sess-{}", hex::encode(&own_nonce));
    let ok = Envelope::new(
        MessageType::HelloOk,
        "hello_ok",
        0,
        serde_json::to_value(HelloOkPayload {
            session_id: session_id.clone(),
            capabilities: node.capabilities.clone(),
        })
        .map_err(NetError::Json)?,
    );
    session.send_envelope(&ok).await?;

    let auth = session.next_envelope().await?;
    if auth.kind != MessageType::IdentityAuth {
        send_auth_failure(session, "auth_failure").await;
        return Err(NetError::State("expected identity_auth".into()));
    }
    let auth: IdentityAuthPayload = serde_json::from_value(auth.payload.clone())
        .map_err(|_| NetError::State("malformed identity_auth".into()))?;
    if auth.device_id != device.id {
        send_auth_failure(session, "auth_failure").await;
        return Err(NetError::Denied("identity mismatch".into()));
    }
    let binding = B64
        .decode(&auth.binding_b64)
        .map_err(|_| NetError::State("bad base64".into()))?;
    let sig = B64
        .decode(&auth.signature_b64)
        .map_err(|_| NetError::State("bad base64".into()))?;
    let expected = session_binding(
        &device.public_key,
        &node.identity_pubkey(),
        &peer_nonce,
        session_id.as_bytes(),
        channel_binding,
        &session_id,
    );
    if binding.as_slice() != expected {
        send_auth_failure(session, "auth_failure").await;
        return Err(NetError::Denied("transcript mismatch".into()));
    }
    if KeyPair::verify(&device.public_key, &sig, &binding).is_err() {
        send_auth_failure(session, "auth_failure").await;
        return Err(NetError::Denied("signature invalid".into()));
    }

    let now = chrono_now();
    {
        let store = node.store.lock().map_err(|_| NetError::State("store poisoned".into()))?;
        let _ = store.mark_connected(&device.id, now, None);
    }
    Ok(LiveSession {
        device_id: device.id,
        session_id,
        peer_nonce,
        own_nonce,
        last_seen_beat: Instant::now(),
        since: Instant::now(),
    })
}

/// Client-side: authenticate ourselves onto a paired peer's session endpoint.
pub async fn open_session<S>(
    node: &LocalNode,
    session: &mut Session<S>,
    channel_binding: &[u8],
    peer_device_id: &str,
    peer_pk: &[u8],
) -> Result<LiveSession>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let own_nonce = new_nonce();
    let hello = Envelope::new(
        MessageType::Hello,
        "hello",
        0,
        serde_json::to_value(HelloPayload {
            device_id: node.device_id(),
            name: node.name.clone(),
            platform: node.platform,
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            capabilities: node.capabilities.clone(),
            nonce: B64.encode(&own_nonce),
        })
        .map_err(NetError::Json)?,
    );
    session.send_envelope(&hello).await?;

    let ok = session.next_envelope().await?;
    if ok.kind != MessageType::HelloOk {
        return Err(NetError::State("expected hello_ok".into()));
    }
    let ok: HelloOkPayload =
        serde_json::from_value(ok.payload.clone()).map_err(|_| NetError::State("malformed".into()))?;
    let session_id = ok.session_id.clone();

    let binding = session_binding(
        &node.identity_pubkey(),
        peer_pk,
        &own_nonce,
        session_id.as_bytes(),
        channel_binding,
        &session_id,
    );
    let sig = node.keypair.sign(&binding);
    let auth = Envelope::new(
        MessageType::IdentityAuth,
        "identity_auth",
        0,
        serde_json::to_value(IdentityAuthPayload {
            device_id: node.device_id(),
            binding_b64: B64.encode(binding),
            signature_b64: B64.encode(sig),
        })
        .map_err(NetError::Json)?,
    );
    session.send_envelope(&auth).await?;
    Ok(LiveSession {
        device_id: peer_device_id.to_string(),
        session_id: session_id.clone(),
        peer_nonce: session_id.into_bytes(),
        own_nonce,
        last_seen_beat: Instant::now(),
        since: Instant::now(),
    })
}

async fn send_auth_failure<S>(session: &mut Session<S>, code: &str)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let _ = session.send_envelope(&auth_failure_envelope(code)).await;
}

/// Heartbeat driver: pings on a cadence and reports the moment a peer stops
/// answering, so `Connected` never outlives the actual connection.
pub struct Heartbeat {
    pub interval: Duration,
    pub timeout: Duration,
}

impl Default for Heartbeat {
    fn default() -> Self {
        Self {
            interval: Duration::from_millis(HEARTBEAT_INTERVAL_MS),
            timeout: Duration::from_millis(HEARTBEAT_TIMEOUT_MS),
        }
    }
}

impl Heartbeat {
    /// True when the peer has not answered within the timeout.
    pub fn is_stale(&self, last_beat: Instant) -> bool {
        last_beat.elapsed() > self.timeout
    }

    pub fn ping_envelope() -> Envelope {
        Envelope::new(MessageType::Ping, "ping", 0, serde_json::Value::Null)
    }

    pub fn pong_envelope(ref_id: &str) -> Envelope {
        Envelope::new(MessageType::Pong, ref_id, 0, serde_json::Value::Null)
    }
}

/// Tracks the sessions this process currently holds, keyed by device id.
#[derive(Default)]
pub struct SessionTable {
    live: HashMap<String, LiveSession>,
}

impl SessionTable {
    pub fn insert(&mut self, s: LiveSession) -> Option<LiveSession> {
        self.live.insert(s.device_id.clone(), s)
    }

    pub fn remove(&mut self, device_id: &str) -> Option<LiveSession> {
        self.live.remove(device_id)
    }

    pub fn get(&self, device_id: &str) -> Option<&LiveSession> {
        self.live.get(device_id)
    }

    pub fn live_ids(&self) -> Vec<String> {
        self.live.keys().cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.live.len()
    }

    pub fn is_empty(&self) -> bool {
        self.live.is_empty()
    }

    /// Devices whose heartbeat lapsed; the caller drops them to `Reconnecting`.
    pub fn stale_ids(&self, hb: &Heartbeat) -> Vec<String> {
        self.live
            .values()
            .filter(|s| hb.is_stale(s.last_seen_beat))
            .map(|s| s.device_id.clone())
            .collect()
    }
}

/// A bounded, non-blocking event fan-out for the UI layer.
pub struct EventBus {
    tx: mpsc::UnboundedSender<RuntimeEvent>,
}

impl EventBus {
    pub fn new() -> (Self, mpsc::UnboundedReceiver<RuntimeEvent>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (Self { tx }, rx)
    }

    pub fn emit(&self, e: RuntimeEvent) {
        // A full queue means the UI is gone; the runtime must not block on it.
        let _ = self.tx.send(e);
    }
}

impl Default for EventBus {
    fn default() -> Self {
        let (bus, _rx) = Self::new();
        bus
    }
}

/// Bind and return the configured listener address.
pub async fn bind(port: u16) -> Result<(tokio::net::TcpListener, SocketAddr)> {
    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let bound = listener.local_addr()?;
    Ok((listener, bound))
}

pub(crate) fn chrono_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Coarse wire code for a failed authentication, never a description of which
/// check tripped.
pub fn coarse_auth_failure(code: &str) -> AuthFailurePayload {
    AuthFailurePayload {
        code: code.to_string(),
    }
}
