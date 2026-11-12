//! The desktop-owned connection endpoint: real mDNS advertise + browse, the
//! TLS accept loop, first-frame dispatch (pairing verifier vs. authenticated
//! session), the QR pairing offer and its parser, pinned client reconnect,
//! heartbeats and the device state machine that feeds the UI.
//!
//! Everything surfaced here comes from real network state. `Connected` is only
//! ever reported for a live, heartbeat-fresh, identity-authenticated session; a
//! device seen only via mDNS is at most `Available`.
//!
//! # QR offer format (canonical, versioned)
//!
//! A pairing offer is a single-line, key-order-independent URI-ish string:
//!
//! ```text
//! udb1?s=<secret>&i=<sid>&h=<host>&p=<port>&d=<device_id>&k=<pin>&v=<version>&e=<expires_at>
//! ```
//!
//! - `s` the 256-bit bootstrap pairing secret, base64url without padding.
//! - `i` the one-time pairing session id (base64url, 16 bytes).
//! - `h` host the claimant must connect to; `p` its TCP port.
//! - `d` the verifier's hex Ed25519 identity (64 hex chars) it claims.
//! - `k` SHA-256 (hex) of the verifier's self-signed CA DER, i.e. the pin.
//! - `v` protocol version; `e` offer expiry in whole seconds since the epoch.
//!
//! The QR deliberately carries no private key material: only the public CA
//! *hash* (the pin) and the short-lived bootstrap secret. Nothing here is
//! persisted to the store or logged.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use udb_core::pairing::{PairingRegistry, PairingSession, PAIRING_SECRET_BYTES};
use udb_core::store::{Store, TrustStatus};
use udb_proto::messages::{
    ClipboardSetPayload, NotifyActionPayload, NotifyPushPayload,
    PairBeginPayload, Platform, TransferAcceptPayload, TransferBeginPayload, NOTIFY_FRAME_MAX,
};
use udb_proto::{Chunk, Envelope, Frame, FrameKind, MessageType, ProtoError, PROTOCOL_VERSION};

use crate::clipboard::{
    classify_clip_receive, clip_log_line, parse_clipboard_receive, ClipReceive, CLIPBOARD_TEXT_MAX,
};
use crate::discovery::{
    parse_service, Discovery, DiscoveryEvent, DiscoveryRoster, SERVICE_TYPE, STALE_AFTER_SECS,
};
use crate::error::{NetError, Result};
use crate::pair::{
    auth_failure_envelope, commit_paired, disconnect_envelope, LocalMaterial, PairEngine,
    PairedOutcome, PeerInfo, EXPORTER_LABEL,
};
use crate::runtime::{
    accept_session, bind, chrono_now, open_session, DeviceState, DeviceView, Heartbeat,
    LiveSession, LocalNode, RuntimeEvent, SessionTable, SessionTrace, CHANNEL_BINDING_LEN,
    HEARTBEAT_INTERVAL_MS, HEARTBEAT_TIMEOUT_MS, PAIRING_TIMEOUT_MS,
};
use crate::session::{Inbound, Session};
use crate::tls::{
    channel_binding_client, channel_binding_server, client_config, pairing_client_config,
    server_config, server_name, PeerCertCapture, TlsIdentity,
};
use crate::transfer::TransferIo;

/// Scheme tag of the canonical QR offer string.
/// Every UDB pairing code begins with this; the version travels in the prefix.
pub const QR_PREFIX: &str = "udb:1:";
/// Pairing payload version, as written into the code and read back.
pub const QR_VERSION: u16 = 1;
/// RFC 5705 exporter context for a normal (already-paired) session channel
/// binding. Both peers pass this verbatim so their exporter outputs match.
pub const SESSION_CB_CONTEXT: &str = "udb-session-v1";

/// What the desktop hands to the UI (and encodes as a QR) for a pairing offer.
///
/// `Debug` is written by hand rather than derived: this struct carries the
/// one-time pairing secret, and a derived impl would print it into any log,
/// panic message or test failure that formats an offer.
#[derive(Clone, Serialize, Deserialize)]
pub struct QrOffer {
    pub sid: String,
    /// base64url of the bootstrap secret; only ever shown on screen / in the QR.
    pub secret_b64: String,
    pub host: String,
    pub port: u16,
    pub device_id: String,
    pub name: String,
    pub platform: String,
    /// hex SHA-256 of the CA DER (the pin).
    pub pin_sha256: String,
    pub expires_at: u64,
    pub qr_text: String,
}

impl std::fmt::Debug for QrOffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QrOffer")
            .field("sid", &self.sid)
            .field("secret_b64", &"[pairing secret redacted]")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("device_id", &self.device_id)
            .field("name", &self.name)
            .field("platform", &self.platform)
            .field("pin_sha256", &self.pin_sha256)
            .field("expires_at", &self.expires_at)
            .field("qr_text", &redact_qr_secret(&self.qr_text))
            .finish()
    }
}

/// Replace the `s=` field of a QR payload, so the offer can be named in a log
/// without releasing the bootstrap secret it carries.
fn redact_qr_secret(text: &str) -> String {
    text.split('&')
        .map(|part| match part.split_once('=') {
            Some((k, _)) if k == "s" || k.ends_with(":s") => format!("{k}=[redacted]"),
            _ => part.to_string(),
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// The same fields after parsing a scanned QR back into a claimant plan.
#[derive(Clone, PartialEq, Eq)]
pub struct ParsedQr {
    pub sid: String,
    pub secret: Vec<u8>,
    pub host: String,
    pub port: u16,
    pub device_id: String,
    pub pin_sha256: String,
    pub version: u16,
    pub expires_at: u64,
}

impl std::fmt::Debug for ParsedQr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedQr")
            .field("sid", &self.sid)
            .field(
                "secret",
                &format_args!("[{} byte pairing secret redacted]", self.secret.len()),
            )
            .field("host", &self.host)
            .field("port", &self.port)
            .field("device_id", &self.device_id)
            .field("pin_sha256", &self.pin_sha256)
            .field("version", &self.version)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Render the canonical QR string.
///
/// The format is fixed by PROTOCOL.md and mirrored byte-for-byte by
/// `apps/android/.../PairQr.kt`; both sides parse what the other emits:
/// `udb:1:sid=..&s=..&a=ip:port&id=..&pin=..&n=..&p=..&e=..`
fn format_qr(o: &QrOffer) -> String {
    let mut body = Vec::with_capacity(8);
    body.push(format!("sid={}", o.sid));
    body.push(format!("s={}", o.secret_b64));
    body.push(format!("a={}:{}", o.host, o.port));
    body.push(format!("id={}", o.device_id.to_lowercase()));
    body.push(format!("pin={}", o.pin_sha256.to_lowercase()));
    body.push(format!("n={}", percent_encode(&o.name)));
    body.push(format!("p={}", o.platform));
    body.push(format!("e={}", o.expires_at));
    format!("{QR_PREFIX}{}", body.join("&"))
}

/// Accepted field names, in emission order. Anything else is rejected.
const QR_FIELDS: [&str; 8] = ["sid", "s", "a", "id", "pin", "n", "p", "e"];
/// Fields a live offer must carry; `n` and `p` are display hints only, the
/// authoritative copy arrives in the peer's `identity_offer`.
const QR_REQUIRED: [&str; 6] = ["sid", "s", "a", "id", "pin", "e"];
/// A live offer lasts two minutes; anything further out is a malformed or
/// hostile code, not a slow scan.
const QR_MAX_TTL_SECS: u64 = 900;

/// Percent-encoding for the name field. Deliberately not form encoding: `+` for
/// space would collide with base64url, and both platforms must emit identical
/// bytes for the same device name.
pub fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.as_bytes() {
        let c = *b as char;
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~') {
            out.push(c);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Inverse of [`percent_encode`]; rejects stray or malformed escapes.
pub fn percent_decode(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return None;
                }
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok()?;
                let byte = u8::from_str_radix(hex, 16).ok()?;
                out.push(byte);
                i += 3;
            }
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(bytes[i]);
                i += 1;
            }
            _ => return None,
        }
    }
    String::from_utf8(out).ok()
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Parse and validate a scanned QR string.
///
/// Strict on purpose: this string is the input to a key agreement, so an
/// unknown field, a duplicate, an uppercase hex id, a non-IPv4 host, a zero
/// port or an absurd expiry is a rejection rather than a warning. Expiry is
/// checked against the caller's clock in [`parse_qr_at`].
pub fn parse_qr(text: &str) -> Result<ParsedQr> {
    parse_qr_at(text, 0)
}

/// [`parse_qr`] plus the liveness checks that need a clock.
pub fn parse_qr_at(text: &str, now: u64) -> Result<ParsedQr> {
    let trimmed = text.trim();
    let rest = trimmed
        .strip_prefix(QR_PREFIX)
        .ok_or_else(|| NetError::State("qr: not a UDB pairing code".into()))?;

    let mut got: HashMap<&str, &str> = HashMap::new();
    for pair in rest.split('&') {
        if pair.is_empty() {
            return Err(NetError::State("qr: empty field".into()));
        }
        let (k, v) = pair
            .split_once('=')
            .ok_or_else(|| NetError::State("qr: malformed pair".into()))?;
        if !QR_FIELDS.contains(&k) {
            return Err(NetError::State("qr: unknown field".into()));
        }
        if got.insert(k, v).is_some() {
            return Err(NetError::State("qr: duplicate field".into()));
        }
    }
    for key in QR_REQUIRED {
        if !got.get(key).is_some_and(|v| !v.is_empty()) {
            return Err(NetError::State(format!("qr: missing field {key}")));
        }
    }

    // sid is a 16-byte base64url identifier, exactly as the registry mints it.
    let sid_raw = URL_SAFE_NO_PAD
        .decode(got["sid"])
        .map_err(|_| NetError::State("qr: sid is not base64url".into()))?;
    if sid_raw.len() != 16 {
        return Err(NetError::State("qr: sid must be 16 bytes".into()));
    }
    let secret = URL_SAFE_NO_PAD
        .decode(got["s"])
        .map_err(|_| NetError::State("qr: secret is not base64url".into()))?;
    if secret.len() != PAIRING_SECRET_BYTES {
        return Err(NetError::State("qr: secret must be 32 bytes".into()));
    }

    // The endpoint is an IPv4 literal plus port; it is a dial hint, never trust.
    let endpoint = got["a"];
    let (host, port) = endpoint
        .rsplit_once(':')
        .ok_or_else(|| NetError::State("qr: endpoint must be ip:port".into()))?;
    let addr: std::net::Ipv4Addr = host
        .parse()
        .map_err(|_| NetError::State("qr: host is not IPv4".into()))?;
    let port: u16 = port
        .parse()
        .map_err(|_| NetError::State("qr: port is not a number".into()))?;
    if port == 0 {
        return Err(NetError::State("qr: zero port".into()));
    }

    // A device id is the lowercase hex of the 32-byte Ed25519 public key.
    if !is_lower_hex(got["id"], 64) {
        return Err(NetError::State("qr: bad device id".into()));
    }
    if !is_lower_hex(got["pin"], 64) {
        return Err(NetError::State("qr: bad pin".into()));
    }
    if let Some(p) = got.get("p") {
        if *p != "windows" && *p != "android" {
            return Err(NetError::State("qr: bad platform".into()));
        }
    }

    let expires_at: u64 = got["e"]
        .parse()
        .map_err(|_| NetError::State("qr: bad expiry".into()))?;
    if now > 0 {
        if expires_at <= now {
            return Err(NetError::State("qr: this pairing code has expired".into()));
        }
        if expires_at - now > QR_MAX_TTL_SECS {
            return Err(NetError::State(
                "qr: expiry is implausibly far in the future".into(),
            ));
        }
    }

    Ok(ParsedQr {
        sid: got["sid"].to_string(),
        secret,
        host: addr.to_string(),
        port,
        device_id: got["id"].to_string(),
        pin_sha256: got["pin"].to_string(),
        version: QR_VERSION,
        expires_at,
    })
}

/// The user's decision on a pending pairing, surfaced from the UI.
#[derive(Debug, Clone)]
enum Consent {
    Approve,
    Reject(String),
    /// The local user never answered. Distinct from an explicit rejection: the
    /// peer must be told why, and the UI must not say "you rejected it".
    Timeout,
}

/// A live session this process owns, plus the pipe used to write to it.
///
/// Both queues are bounded on purpose. An unbounded control queue would let a
/// caller pile envelopes into memory behind a peer that has stopped reading; an
/// unbounded data queue would do the same with file chunks. A full queue is a
/// signal to drop-and-count (see [`Endpoint::route_data`]), never to grow.
struct Active {
    tx: mpsc::Sender<Envelope>,
    /// The transfer's own frames, in order. One frame carries either kind because
    /// a file transfer's `begin`, chunks and `complete` must reach the peer in
    /// that sequence: two independent queues would let the completion overtake
    /// the last chunk, which the peer can only read as a corrupt transfer.
    frame_tx: mpsc::Sender<OutFrame>,
}

/// One outbound frame on a session, in the order the transfer asked for it.
#[derive(Debug, Clone)]
pub enum OutFrame {
    Control(Envelope),
    Data(Chunk),
}

/// Inbound control envelopes buffered per session.
pub const CONTROL_QUEUE_DEPTH: usize = 64;
/// Inbound data chunks buffered per session before the producer must slow down.
/// 16 is deliberately small: it is a latency buffer, not a staging area, and
/// 16 x `MAX_ROUTED_CHUNK_BYTES` is the worst-case memory one session may hold.
pub const DATA_QUEUE_DEPTH: usize = 16;
/// A chunk larger than this is refused rather than buffered. The wire permits
/// frames up to `MAX_DATA_FRAME` (8 MiB); routing 8 MiB per queued chunk would
/// turn a peer's choice of chunk size into a memory attack on this device.
pub const MAX_ROUTED_CHUNK_BYTES: usize = 1 << 20;

/// Where one session's inbound data frames go, and what happened to them.
struct DataSink {
    tx: mpsc::Sender<Chunk>,
    /// Chunks refused because the queue was full or the chunk was oversized.
    /// Counted and traced, never silently dropped.
    dropped: u64,
    /// True while an incoming transfer owns this session's frames. Then chunks go
    /// to the transfer's queue instead, so a file's data and its control frames
    /// keep the order the peer sent them in - see [`ReplySink`].
    to_transfer: bool,
}

/// Where one session's transfer-conversation frames go: the control frames the
/// heartbeat arms did not consume *and*, while an incoming file is being
/// received, its data frames.
///
/// One queue for both kinds is the whole point. Two queues would let
/// `transfer_complete` overtake the last chunk, and the receiver could only read
/// that as a truncated file - the same ordering fact M1 had to fix on the way out.
struct ReplySink {
    tx: mpsc::Sender<Inbound>,
    /// Frames refused because nothing was reading them. A dropped acceptance is
    /// not silently lost: the waiting sender times out and says so.
    dropped: u64,
    /// Clipboard items that arrived with no application subscriber. Counted
    /// because an uncounted drop here is indistinguishable, from the peer's side,
    /// from a device that chose to ignore them. Kept beside `dropped` because this
    /// is the session's own bookkeeping, even though a clipboard frame never enters
    /// the queue these two counters describe.
    unrouted_clip: u64,
}

#[derive(Default)]
struct Shared {
    registry: PairingRegistry,
    /// The currently offered session, already taken from the registry so it is
    /// single-use: pairing `take`s it, a replay then finds nothing.
    active_offer: Option<PairingSession>,
    roster: DiscoveryRoster,
    sessions: SessionTable,
    senders: HashMap<String, Active>,
    /// Write receivers parked between registration and the serving task.
    pending_rx: HashMap<String, mpsc::Receiver<Envelope>>,
    /// Data-frame receivers parked the same way, handed to whoever consumes
    /// chunks for that peer.
    data: HashMap<String, DataSink>,
    pending_data_rx: HashMap<String, mpsc::Receiver<Chunk>>,
    /// Outbound transfer frames parked until the serving task takes them. The
    /// serving task is the only writer of the socket, so this is how a transfer
    /// feeds bytes to a session it does not own - and one queue, so the order it
    /// writes them in is the order the peer reads them in.
    pending_frame_rx: HashMap<String, mpsc::Receiver<OutFrame>>,
    /// Inbound control envelopes the heartbeat arms did not consume, for the one
    /// caller waiting on an answer (a transfer acceptance or result). While an
    /// incoming file is being received this same queue carries its data frames, so
    /// the conversation keeps the peer's order.
    replies: HashMap<String, ReplySink>,
    pending_reply_rx: HashMap<String, mpsc::Receiver<Inbound>>,
    /// Per-device transient pairing phase shown to the UI.
    pairing: HashMap<String, DeviceState>,
    /// Lifecycle records for correlation with the peer's log, keyed by the id
    /// both sides agree on: the pairing sid until a session id exists.
    traces: HashMap<String, SessionTrace>,
    pairing_approver: Option<(String, mpsc::UnboundedSender<Consent>)>,
    /// Explicit non-live states (reconnecting / connection-failed) with a note.
    flags: HashMap<String, (DeviceState, Option<String>)>,
    subs: Vec<mpsc::UnboundedSender<RuntimeEvent>>,
    incoming_clips: HashMap<String, ClipboardSetPayload>,
    incoming_notifications: HashMap<String, VecDeque<NotifyPushPayload>>,
    incoming_notification_actions: HashMap<String, VecDeque<NotifyActionPayload>>,
    bound: Option<SocketAddr>,
    firewall_note: Option<String>,
    /// Kept alive so the advertisement persists for the endpoint's lifetime.
    advertise_daemon: Option<ServiceDaemon>,
}

/// The desktop runtime. Construct, then [`Endpoint::start`] to spawn the accept,
/// discovery and heartbeat loops.
pub struct Endpoint {
    node: Arc<LocalNode>,
    identity: Arc<TlsIdentity>,
    acceptor: TlsAcceptor,
    host: String,
    shared: Arc<Mutex<Shared>>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn platform_name(p: Platform) -> &'static str {
    match p {
        Platform::Windows => "windows",
        Platform::Android => "android",
    }
}

/// The wire name of a message type (`pair_begin`, `identity_offer`, ...), so a
/// reported failure reads the same as the protocol and the peer's logs.
fn message_type_name(t: MessageType) -> String {
    match serde_json::to_string(&t) {
        Ok(s) => s.trim_matches('"').to_string(),
        Err(_) => format!("{t:?}"),
    }
}

/// Best-effort primary non-loopback IPv4 via the "connect a UDP socket to a
/// public address and read the chosen local address" trick (no packet is sent).
/// `None` when there is no usable route.
pub fn detect_primary_ipv4() -> Option<IpAddr> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:53").ok()?;
    match sock.local_addr().ok()? {
        SocketAddr::V4(v4) if !v4.ip().is_loopback() => Some(IpAddr::V4(*v4.ip())),
        _ => None,
    }
}

impl Endpoint {
    /// Build an endpoint from local node material, the TLS identity it presents,
    /// the host to advertise / put in QR offers, and the TCP port to bind.
    pub fn new(
        node: LocalNode,
        identity: TlsIdentity,
        host: String,
        port: u16,
    ) -> Result<Arc<Self>> {
        let acceptor = TlsAcceptor::from(server_config(&identity)?);
        Ok(Arc::new(Self {
            node: Arc::new(node),
            identity: Arc::new(identity),
            acceptor,
            host,
            shared: Arc::new(Mutex::new(Shared {
                bound: Some(SocketAddr::from(([0, 0, 0, 0], port))),
                ..Default::default()
            })),
        }))
    }

    pub fn self_device_id(&self) -> String {
        self.node.device_id()
    }

    /// The device store this endpoint was built with, shared rather than copied.
    ///
    /// The application owns the database; the endpoint was handed it. This hands the same
    /// handle back so a transfer journal and a startup recovery pass write into the one
    /// store the sessions are already using - a second database would be a second answer to
    /// what a restart should offer.
    pub fn transfer_store(&self) -> Arc<Mutex<Store>> {
        self.node.store.clone()
    }

    pub fn bound_addr(&self) -> Option<SocketAddr> {
        self.shared.lock().ok()?.bound
    }

    /// Real firewall diagnostic run on this machine; `None` means the check did
    /// not apply or inbound traffic is not obviously blocked. Reported, never
    /// silent.
    pub fn firewall_note(&self) -> Option<String> {
        self.shared.lock().ok()?.firewall_note.clone()
    }

    /// A fresh stream of runtime events for one UI subscriber.
    pub fn subscribe(&self) -> mpsc::UnboundedReceiver<RuntimeEvent> {
        let (tx, rx) = mpsc::unbounded_channel();
        if let Ok(mut s) = self.shared.lock() {
            s.subs.push(tx);
        }
        rx
    }

    /// Publish one event to every listener, and report whether at least one took
    /// it. A closed receiver is retired on the way, so `false` means this process
    /// has nobody left to tell - which a caller that is about to drop something on
    /// the floor needs to know.
    fn emit(&self, e: RuntimeEvent) -> bool {
        let Ok(mut s) = self.shared.lock() else {
            return false;
        };
        let mut delivered = false;
        s.subs.retain(|tx| {
            let took = tx.send(e.clone()).is_ok();
            delivered |= took;
            took
        });
        delivered
    }

    fn emit_view_for(&self, device_id: &str) {
        if let Some(view) = self.view_for(device_id) {
            self.emit(RuntimeEvent::DeviceChanged(view));
        }
    }

    /// Spawn the accept loop, the mDNS advertise + browse and the heartbeat
    /// reconciler. Returns once the listener is bound.
    ///
    /// `accept_session` holds a `std` mutex guard across an await, so its future
    /// is not `Send`; the connection handlers therefore run on a dedicated
    /// current-thread runtime as `LocalSet` tasks. The mDNS browser uses a
    /// blocking channel receive and lives on its own OS thread.
    pub async fn start(self: &Arc<Self>) -> Result<()> {
        let requested = self
            .shared
            .lock()
            .map_err(|_| NetError::State("poisoned".into()))?
            .bound
            .map(|b| b.port())
            .unwrap_or(0);

        // Bind inside the endpoint's own runtime so the listener and its accept
        // loop share one IO driver, and report the bound address back.
        let ep = self.clone();
        let (tx, rx) = std::sync::mpsc::channel::<Result<SocketAddr>>();
        std::thread::spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    let _ = tx.send(Err(NetError::State(e.to_string())));
                    return;
                }
            };
            let bound = match rt.block_on(bind(requested)) {
                Ok((listener, bound)) => {
                    let _ = tx.send(Ok(bound));
                    listener
                }
                Err(e) => {
                    let _ = tx.send(Err(e));
                    return;
                }
            };
            let local = tokio::task::LocalSet::new();
            local.spawn_local(ep.clone().accept_loop(bound));
            local.spawn_local(ep.reconcile_loop());
            rt.block_on(local);
        });
        let bound = rx
            .recv()
            .map_err(|_| NetError::State("accept thread exited before binding".into()))??;

        {
            let mut s = self
                .shared
                .lock()
                .map_err(|_| NetError::State("poisoned".into()))?;
            s.bound = Some(bound);
            s.firewall_note = firewall_diagnostic(bound.port());
        }
        self.identity_advertise(bound.port())?;

        // Blocking mDNS browser on its own thread; it only touches the shared
        // roster and the event fan-out, both thread-safe.
        let ep = self.clone();
        std::thread::spawn(move || ep.browse());

        Ok(())
    }

    fn identity_advertise(&self, port: u16) -> Result<()> {
        let id = self.node.device_id();
        let short = &id[..8];
        let instance = format!("UDB-{short}");
        let hostname = format!("udb-{short}.local.");
        let txt = Discovery::txt_record(
            PROTOCOL_VERSION,
            &id,
            &self.node.name,
            platform_name(self.node.platform),
            &self.node.capabilities,
            port,
        );
        // `Discovery::advertise` carries no A records (empty address), so a peer
        // can never resolve it; register directly with addr_auto so the daemon
        // fills this host's interface addresses, which is what makes the
        // advertisement genuinely reachable.
        let info = ServiceInfo::new(
            SERVICE_TYPE,
            &instance,
            &hostname,
            "",
            port,
            HashMap::from_iter(txt),
        )
        .map_err(|e| NetError::State(e.to_string()))?
        .enable_addr_auto();
        let daemon = ServiceDaemon::new().map_err(|e| NetError::State(e.to_string()))?;
        daemon
            .register(info)
            .map_err(|e| NetError::State(e.to_string()))?;
        if let Ok(mut s) = self.shared.lock() {
            s.advertise_daemon = Some(daemon);
        }
        Ok(())
    }

    fn browse(&self) {
        let daemon = match ServiceDaemon::new() {
            Ok(d) => d,
            Err(_) => return,
        };
        let rx = match daemon.browse(SERVICE_TYPE) {
            Ok(r) => r,
            Err(_) => return,
        };
        let self_id = self.node.device_id();
        loop {
            match rx.recv_timeout(Duration::from_millis(600)) {
                Ok(ServiceEvent::ServiceResolved(info)) => {
                    let Some(rec) = parse_service(&info) else {
                        continue;
                    };
                    if rec.device_id == self_id {
                        continue;
                    }
                    let did = rec.device_id.clone();
                    let changed = {
                        let Ok(mut s) = self.shared.lock() else {
                            continue;
                        };
                        matches!(s.roster.apply(rec), Some(DiscoveryEvent::Seen(_)))
                    };
                    if changed {
                        self.emit_view_for(&did);
                    }
                }
                Ok(ServiceEvent::ServiceRemoved(_, fullname)) => {
                    let lost = {
                        let Ok(mut s) = self.shared.lock() else {
                            continue;
                        };
                        s.roster.lost_by_instance(&fullname)
                    };
                    if let Some(id) = lost {
                        self.emit_view_for(&id);
                    }
                }
                Ok(_) => {}
                Err(_) => {
                    if rx.is_disconnected() {
                        break;
                    }
                    continue;
                }
            }
        }
    }

    async fn reconcile_loop(self: Arc<Self>) {
        let hb = Heartbeat::default();
        let mut ticker = tokio::time::interval(Duration::from_millis(HEARTBEAT_TIMEOUT_MS / 4));
        loop {
            ticker.tick().await;
            let stale = {
                let Ok(s) = self.shared.lock() else { continue };
                s.sessions.stale_ids(&hb)
            };
            for id in stale {
                self.close_local(
                    &id,
                    DeviceState::Reconnecting,
                    Some("heartbeat lost".into()),
                );
            }
            let lost = {
                let Ok(mut s) = self.shared.lock() else {
                    continue;
                };
                s.roster.prune(Duration::from_secs(STALE_AFTER_SECS))
            };
            for id in lost {
                self.emit_view_for(&id);
            }
        }
    }

    async fn accept_loop(self: Arc<Self>, listener: TcpListener) {
        loop {
            match listener.accept().await {
                Ok((tcp, peer)) => {
                    let ep = self.clone();
                    // `spawn_local` (not `spawn`): the hello path runs
                    // `accept_session`, whose future is not `Send`.
                    tokio::task::spawn_local(async move {
                        let _ = ep.handle_connection(tcp, peer).await;
                    });
                }
                Err(_) => continue,
            }
        }
    }

    async fn handle_connection(self: Arc<Self>, tcp: TcpStream, peer: SocketAddr) -> Result<()> {
        let mut stream = self.acceptor.accept(tcp).await?;
        // Read the first frame from raw bytes so we can dispatch pairing vs.
        // session before committing the stream to a Session (and re-feed it).
        let (raw, first) = read_first_frame(&mut stream).await?;
        let server_conn = stream.get_ref().1;

        // Channel binding is computed over the *completed* handshake, keyed by a
        // context both peers share: the pairing session id for a pairing
        // handshake, a fixed constant for an already-paired session.
        let cb_context = match first.kind {
            MessageType::PairBegin => payload::<PairBeginPayload>(&first)?.sid.clone(),
            MessageType::Hello => SESSION_CB_CONTEXT.to_string(),
            _ => {
                let mut session = Session::new(PushStream::new(raw, stream));
                let _ = session
                    .send_envelope(&auth_failure_envelope("unexpected_first_frame"))
                    .await;
                return Ok(());
            }
        };
        let cb = channel_binding_server(
            server_conn,
            EXPORTER_LABEL,
            &cb_context,
            CHANNEL_BINDING_LEN,
        )?;

        let mut session = Session::new(PushStream::new(raw, stream));
        match first.kind {
            MessageType::PairBegin => {
                // The pairing path never runs `accept_session`; a session is
                // only ever established over the normal (non-pairing) server
                // config on the `hello` branch below.
                let (id, sid) = self
                    .run_pairing(&mut session, cb, peer.ip().to_string())
                    .await?;
                self.serve_live(session, id, sid, "inbound").await;
                Ok(())
            }
            MessageType::Hello => {
                // Session path: the peer's pin was validated by `client_config`
                // on the other side; here `peer_pin_validated` is only ever true.
                match accept_session(&self.node, &mut session, &cb, true).await {
                    Ok(live) => {
                        let id = live.device_id.clone();
                        let sid = live.session_id.clone();
                        // An inbound peer address is only an observation: behind
                        // NAT it is routinely not dialable back, so it is not
                        // recorded as a reconnect endpoint. Discovery is.
                        self.register_session(live, None, "inbound");
                        self.serve_live(session, id, sid, "inbound").await;
                        Ok(())
                    }
                    Err(_) => Ok(()), // accept_session already sent auth_failure
                }
            }
            _ => Ok(()),
        }
    }

    /// Create a fresh single-use, expiring pairing offer and return everything
    /// the UI needs to render its QR and start the countdown.
    pub fn start_pairing_offer(&self, ttl_secs: u64) -> Result<QrOffer> {
        let now = chrono_now() as u64;
        let mut s = self
            .shared
            .lock()
            .map_err(|_| NetError::State("poisoned".into()))?;
        let sid = s.registry.create(now, ttl_secs);
        // Extract the session (its secret) for display; consume keeps it one-time.
        let session = s
            .registry
            .consume(&sid, now)
            .map_err(|e| NetError::State(e.to_string()))?;
        let pin_sha256 = sha256_hex(&self.identity.ca_der);
        let port = s.bound.map(|b| b.port()).unwrap_or(0);
        let mut offer = QrOffer {
            sid: session.sid.clone(),
            secret_b64: URL_SAFE_NO_PAD.encode(session.secret.expose()),
            host: self.host.clone(),
            port,
            device_id: self.node.device_id(),
            name: self.node.name.clone(),
            platform: platform_name(self.node.platform).to_string(),
            pin_sha256,
            expires_at: session.expires_at,
            qr_text: String::new(),
        };
        offer.qr_text = format_qr(&offer);
        s.active_offer = Some(session);
        Ok(offer)
    }

    /// Cancel the live offer (its countdown hit zero or the user dismissed it).
    pub fn cancel_pairing_offer(&self) {
        let Ok(mut s) = self.shared.lock() else {
            return;
        };
        if let Some(sess) = s.active_offer.take() {
            s.registry.cancel(&sess.sid);
        }
    }

    /// Approve the single pending pairing, if any.
    pub fn approve_current_pairing(&self) -> Result<()> {
        let tx = {
            let Ok(s) = self.shared.lock() else {
                return Err(NetError::State("poisoned".into()));
            };
            s.pairing_approver.as_ref().map(|(_, t)| t.clone())
        };
        let tx = tx.ok_or_else(|| NetError::State("no pending pairing to approve".into()))?;
        let _ = tx.send(Consent::Approve);
        Ok(())
    }

    /// Reject the single pending pairing with a reason.
    pub fn reject_current_pairing(&self, reason: &str) -> Result<()> {
        let tx = {
            let Ok(s) = self.shared.lock() else {
                return Err(NetError::State("poisoned".into()));
            };
            s.pairing_approver.as_ref().map(|(_, t)| t.clone())
        };
        let tx = tx.ok_or_else(|| NetError::State("no pending pairing to reject".into()))?;
        let _ = tx.send(Consent::Reject(reason.to_string()));
        Ok(())
    }

    /// Drive a verifier-side pairing to completion (or failure), sourcing local
    /// consent from the UI. On success the peer row is committed and a live
    /// session handle is returned; the caller then serves heartbeats on it.
    async fn run_pairing<S>(
        self: &Arc<Self>,
        session: &mut Session<S>,
        cb: Vec<u8>,
        peer_ip: String,
    ) -> Result<(String, String)>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        {
            let rate_limited = {
                let now = chrono_now() as u64;
                let Ok(s) = self.shared.lock() else {
                    return Err(NetError::State("poisoned".into()));
                };
                s.registry.rate_limited(&peer_ip, now)
            };
            if rate_limited {
                let _ = session
                    .send_envelope(&auth_failure_envelope("rate_limited"))
                    .await;
                self.fail_pairing_offer("", &peer_ip, MessageType::PairBegin, "rate_limited");
                return Err(NetError::Denied("rate limited".into()));
            }
        }
        // Consume the single-use offer the claimant is answering. Releasing the
        // lock before any await keeps the accept future `Send`.
        let consumed = {
            let Ok(mut s) = self.shared.lock() else {
                return Err(NetError::State("poisoned".into()));
            };
            match s.active_offer.take() {
                Some(offer) if offer.is_live(chrono_now() as u64) => Ok((
                    offer.secret.expose().to_vec(),
                    offer.sid.clone(),
                    offer.expires_at,
                )),
                Some(offer) => Err(("pairing_expired", offer.sid.clone())),
                None => Err(("no_active_offer", String::new())),
            }
        };
        let (secret, sid, expires_at) = match consumed {
            Ok(t) => t,
            Err((code, claimed_sid)) => {
                let _ = session.send_envelope(&auth_failure_envelope(code)).await;
                self.fail_pairing_offer(&claimed_sid, &peer_ip, MessageType::PairBegin, code);
                return Err(NetError::Denied(code.to_string()));
            }
        };

        let material = LocalMaterial {
            identity_pubkey: self.node.identity_pubkey(),
            name: self.node.name.clone(),
            platform: self.node.platform,
            ca_cert_der: self.identity.ca_der.clone(),
            capabilities: self.node.capabilities.clone(),
            pairing_secret: secret,
            sid: sid.clone(),
            channel_binding: cb,
            now: chrono_now() as u64,
            expires_at,
        };
        let mut engine = match PairEngine::verifier(material, self.node.keypair.clone()) {
            Ok(e) => e,
            Err(err) => {
                self.fail_pairing_offer(&sid, &peer_ip, MessageType::PairBegin, "internal_error");
                return Err(err);
            }
        };

        let outcome = self
            .drive_pairing(session, &mut engine, &peer_ip, "inbound")
            .await?;

        self.commit_outcome(&outcome)?;
        {
            let Ok(mut s) = self.shared.lock() else {
                return Err(NetError::State("poisoned".into()));
            };
            s.pairing.remove(&outcome.peer.id);
        }
        let live = LiveSession {
            device_id: outcome.peer.id.clone(),
            session_id: outcome.session_id.clone(),
            peer_nonce: Vec::new(),
            own_nonce: Vec::new(),
            last_seen_beat: Instant::now(),
            since: Instant::now(),
        };
        let id = live.device_id.clone();
        let sid = live.session_id.clone();
        // Inbound: the peer dialled us, so its socket address proves nothing
        // about dialling back. Not stored as a reconnect endpoint.
        self.register_session(live, None, "inbound");
        Ok((id, sid))
    }

    /// Connect to an already-paired device over pinned TLS and open a session,
    /// resolving the endpoint from the mDNS roster or the stored last endpoint.
    pub async fn pair_with_qr(self: &Arc<Self>, qr_text: &str) -> Result<()> {
        // Validated against this device's clock: an expired code must not be
        // dialed at all, and an implausibly distant expiry is a malformed code.
        let qr = match parse_qr_at(qr_text, chrono_now() as u64) {
            Ok(qr) => qr,
            Err(e) => {
                self.fail_pairing_offer("", "", MessageType::Unknown, "bad_qr");
                return Err(e);
            }
        };
        if self
            .shared
            .lock()
            .map_err(|_| NetError::State("poisoned".into()))?
            .senders
            .contains_key(&qr.device_id)
        {
            return Ok(());
        }
        let addr = (qr.host.as_str(), qr.port)
            .to_socket_addrs()
            .map_err(|e| NetError::State(e.to_string()))?
            .next()
            .ok_or_else(|| NetError::State("cannot resolve qr host".into()))?;
        let peer_ip = addr.ip().to_string();
        let tcp = match TcpStream::connect(addr).await {
            Ok(t) => t,
            Err(e) => {
                self.fail_pairing_offer(
                    &qr.sid,
                    &peer_ip,
                    MessageType::PairBegin,
                    "connection_lost",
                );
                return Err(NetError::from(e));
            }
        };
        let capture = PeerCertCapture::new();
        let connector = match pairing_client_config(capture.clone()) {
            Ok(cfg) => TlsConnector::from(cfg),
            Err(e) => {
                self.fail_pairing_offer(
                    &qr.sid,
                    &peer_ip,
                    MessageType::PairBegin,
                    "internal_error",
                );
                return Err(e);
            }
        };
        let stream = match connector.connect(server_name(), tcp).await {
            Ok(s) => s,
            Err(e) => {
                // A pairing handshake that will not complete is a lost connection
                // as far as the user is concerned; the code says which layer.
                self.fail_pairing_offer(
                    &qr.sid,
                    &peer_ip,
                    MessageType::PairBegin,
                    "connection_lost",
                );
                return Err(NetError::from(e));
            }
        };

        // The pairing handshake is now done. Before trusting anything, bind the
        // captured chain to the QR's claimed pin: the device's CA (its trust
        // anchor) must be the certificate presented, hashed to `pin_sha256`.
        let chain = capture.captured();
        if !chain.iter().any(|der| sha256_hex(der) == qr.pin_sha256) {
            self.fail_pairing_offer(&qr.sid, &peer_ip, MessageType::PairBegin, "pin_mismatch");
            return Err(NetError::PinMismatch);
        }
        let cb = match channel_binding_client(
            stream.get_ref().1,
            EXPORTER_LABEL,
            &qr.sid,
            CHANNEL_BINDING_LEN,
        ) {
            Ok(cb) => cb,
            Err(e) => {
                self.fail_pairing_offer(
                    &qr.sid,
                    &peer_ip,
                    MessageType::PairBegin,
                    "internal_error",
                );
                return Err(e);
            }
        };
        let mut session = Session::new(stream);
        let material = LocalMaterial {
            identity_pubkey: self.node.identity_pubkey(),
            name: self.node.name.clone(),
            platform: self.node.platform,
            ca_cert_der: self.identity.ca_der.clone(),
            capabilities: self.node.capabilities.clone(),
            pairing_secret: qr.secret.clone(),
            sid: qr.sid.clone(),
            channel_binding: cb,
            now: chrono_now() as u64,
            expires_at: qr.expires_at,
        };
        let mut engine = PairEngine::claimant(material, self.node.keypair.clone());
        let outcome = self
            .drive_pairing(&mut session, &mut engine, &peer_ip, "outbound")
            .await?;
        self.commit_outcome(&outcome)?;
        {
            let Ok(mut s) = self.shared.lock() else {
                return Err(NetError::State("poisoned".into()));
            };
            s.pairing.remove(&outcome.peer.id);
        }
        let live = LiveSession {
            device_id: outcome.peer.id.clone(),
            session_id: outcome.session_id.clone(),
            peer_nonce: Vec::new(),
            own_nonce: Vec::new(),
            last_seen_beat: Instant::now(),
            since: Instant::now(),
        };
        let id = live.device_id.clone();
        let sid = live.session_id.clone();
        // The address this side dialled, port included: that is what a later
        // reconnect dials again.
        self.register_session(live, Some(&addr.to_string()), "outbound");
        // Hand the socket to a background heartbeat task so this call returns
        // once the session is established, not when it closes.
        let ep = self.clone();
        tokio::spawn(async move { ep.serve_live(session, id, sid, "outbound").await });
        Ok(())
    }

    /// Connect to an already-paired device over pinned TLS and open a session.
    pub async fn connect_to_paired(self: &Arc<Self>, device_id: &str) -> Result<()> {
        if self
            .shared
            .lock()
            .map_err(|_| NetError::State("poisoned".into()))?
            .senders
            .contains_key(device_id)
        {
            return Ok(()); // already live
        }
        let (peer_pk, pinned, last_endpoint) = {
            let store = self
                .node
                .store
                .lock()
                .map_err(|_| NetError::State("store poisoned".into()))?;
            let device = store
                .get_device(device_id)
                .map_err(|_| NetError::Denied("device is not paired".into()))?;
            if device.trust_status != TrustStatus::Trusted {
                return Err(NetError::Denied("device is not trusted".into()));
            }
            (
                device.public_key.clone(),
                store
                    .pinned_ca_certs()
                    .map_err(|e| NetError::State(e.to_string()))?,
                device.last_endpoint.clone(),
            )
        };

        let addr = self.resolve_endpoint(device_id, last_endpoint.as_deref())?;
        self.flag_device(device_id, DeviceState::Authenticating, None);

        let tcp = TcpStream::connect(addr).await.map_err(|e| {
            // This address came from discovery or from an earlier inbound socket,
            // and the attempt just proved it is not dialable from here - a
            // NAT-private emulator address is the usual case. Say which one, so
            // it is never mistaken for a trusted peer that is merely asleep.
            self.flag_device(
                device_id,
                DeviceState::ConnectionFailed,
                Some(format!("endpoint unreachable ({addr}): {e}")),
            );
            NetError::Io(e)
        })?;
        let connector = TlsConnector::from(client_config(&pinned)?);
        let stream = connector.connect(server_name(), tcp).await.map_err(|e| {
            self.flag_device(
                device_id,
                DeviceState::ConnectionFailed,
                Some("tls handshake failed".into()),
            );
            NetError::Io(e)
        })?;
        let cb = channel_binding_client(
            stream.get_ref().1,
            EXPORTER_LABEL,
            SESSION_CB_CONTEXT,
            CHANNEL_BINDING_LEN,
        )?;
        let mut session = Session::new(stream);
        let live = open_session(&self.node, &mut session, &cb, device_id, &peer_pk)
            .await
            .map_err(|e| {
                self.flag_device(
                    device_id,
                    DeviceState::ConnectionFailed,
                    Some("session auth failed".into()),
                );
                e
            })?;
        let id = live.device_id.clone();
        let sid = live.session_id.clone();
        // The address this side dialled, port included: that is what a later
        // reconnect dials again.
        self.register_session(live, Some(&addr.to_string()), "outbound");
        let ep = self.clone();
        tokio::spawn(async move { ep.serve_live(session, id, sid, "outbound").await });
        Ok(())
    }

    fn resolve_endpoint(&self, device_id: &str, last_endpoint: Option<&str>) -> Result<SocketAddr> {
        let roster_hit = {
            let Ok(s) = self.shared.lock() else {
                return Err(NetError::State("poisoned".into()));
            };
            s.roster.get(device_id).and_then(|r| r.endpoint())
        };
        if let Some((ip, port)) = roster_hit {
            return Ok(SocketAddr::new(ip, port));
        }
        if let Some(ep) = last_endpoint {
            if let Some((h, p)) = ep.rsplit_once(':') {
                if let (Ok(ip), Ok(port)) = (IpAddr::from_str(h), p.parse::<u16>()) {
                    return Ok(SocketAddr::new(ip, port));
                }
            }
            if let Ok(addr) = SocketAddr::from_str(&ep) {
                return Ok(addr);
            }
        }
        Err(NetError::Denied("no known endpoint".into()))
    }

    /// Politely disconnect a live session: send `disconnect`, then close.
    pub fn disconnect(&self, device_id: &str) {
        let tx = {
            let Ok(mut s) = self.shared.lock() else {
                return;
            };
            s.senders.remove(device_id).map(|a| a.tx)
        };
        if let Some(tx) = tx {
            // `try_send`, because the control queue is bounded: if it is full the
            // serving task has already stopped draining it, so the polite frame
            // cannot be promised. Dropping `tx` below ends that task and closes
            // the socket either way, which is what the user asked for.
            let _ = tx.try_send(disconnect_envelope("user_disconnect"));
        }
        self.set_flag(
            device_id,
            DeviceState::Offline,
            Some("Disconnected locally".into()),
        );
        self.emit_view_for(device_id);
    }

    /// Remove a device and its pin entirely. Its next handshake will fail.
    pub fn forget(&self, device_id: &str) -> Result<()> {
        self.close_live(device_id);
        {
            let Ok(mut s) = self.shared.lock() else {
                return Err(NetError::State("poisoned".into()));
            };
            s.roster.forget(device_id);
            s.flags.remove(device_id);
            s.pairing.remove(device_id);
        }
        {
            let store = self.node
                .store
                .lock()
                .map_err(|_| NetError::State("store poisoned".into()))?;
            store
                .remove_device(device_id)
                .map_err(|e| NetError::State(e.to_string()))?;
            let _ = store.delete_settings_under(&format!("clipboard_sync:{device_id}"));
            let _ = store.delete_settings_under(&format!("notification_sync:{device_id}"));
            let _ = store.delete_settings_under(&format!("notif_filter:{device_id}"));
        }
        self.emit(RuntimeEvent::DeviceRemoved {
            device_id: device_id.to_string(),
        });
        Ok(())
    }

    /// Revoke trust but keep the row for history. The pin disappears, so the
    /// device can no longer complete a pinned handshake.
    pub fn revoke(&self, device_id: &str) -> Result<()> {
        self.close_live(device_id);
        {
            let Ok(mut s) = self.shared.lock() else {
                return Err(NetError::State("poisoned".into()));
            };
            s.flags.insert(
                device_id.to_string(),
                (DeviceState::Unpaired, Some("Revoked".into())),
            );
        }
        {
            let store = self.node
                .store
                .lock()
                .map_err(|_| NetError::State("store poisoned".into()))?;
            store
                .revoke_device(device_id, chrono_now())
                .map_err(|e| NetError::State(e.to_string()))?;
            let _ = store.delete_settings_under(&format!("clipboard_sync:{device_id}"));
            let _ = store.delete_settings_under(&format!("notification_sync:{device_id}"));
            let _ = store.delete_settings_under(&format!("notif_filter:{device_id}"));
        }
        self.emit_view_for(device_id);
        Ok(())
    }

    /// The live device list. Every state is derived from the store, the mDNS
    /// roster and the current authenticated sessions — never a fabricated value.
    pub fn list_devices(&self) -> Vec<DeviceView> {
        let mut ids: Vec<String> = Vec::new();
        {
            let Ok(s) = self.shared.lock() else {
                return Vec::new();
            };
            for r in s.roster.list() {
                if r.device_id != self.node.device_id() && !ids.contains(&r.device_id) {
                    ids.push(r.device_id.clone());
                }
            }
            for id in s.sessions.live_ids() {
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
            for id in s.pairing.keys() {
                if !ids.contains(id) {
                    ids.push(id.clone());
                }
            }
            for id in s.flags.keys() {
                if !ids.contains(id) {
                    ids.push(id.clone());
                }
            }
        }
        if let Ok(store) = self.node.store.lock() {
            for d in store.list_devices().unwrap_or_default() {
                if d.id != self.node.device_id() && !ids.contains(&d.id) {
                    ids.push(d.id.clone());
                }
            }
        }
        let mut out = Vec::new();
        for id in ids {
            if let Some(v) = self.view_for(&id) {
                out.push(v);
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    fn view_for(&self, device_id: &str) -> Option<DeviceView> {
        let record = self.node.store.lock().ok()?.get_device(device_id).ok();
        let shared = self.shared.lock().ok()?;
        let in_roster = shared.roster.get(device_id).cloned();
        let live = {
            match shared.sessions.get(device_id) {
                Some(s) => !Heartbeat::default().is_stale(s.last_seen_beat),
                None => false,
            }
        };
        let pairing = shared.pairing.get(device_id).copied();
        let flag = shared.flags.get(device_id).cloned();
        drop(shared);

        let trusted = record
            .as_ref()
            .map(|r| r.trust_status == TrustStatus::Trusted)
            .unwrap_or(false);
        let revoked = record
            .as_ref()
            .map(|r| r.trust_status == TrustStatus::Revoked)
            .unwrap_or(false);

        // A device is something this runtime can actually name: it is in the
        // trust store, it has a live session, a pairing is in flight, or
        // discovery currently sees it. A leftover transient flag for a peer that
        // is none of those was one failed handshake, not a device, and listing
        // it produced an `Unknown / Offline` row in the paired list.
        if !(trusted || revoked || live || pairing.is_some() || in_roster.is_some()) {
            return None;
        }

        // Discovery alone caps at `Available`; `Connected` requires a live,
        // heartbeat-fresh, authenticated session.
        let state = if live {
            DeviceState::Connected
        } else if let Some(p) = pairing {
            p
        } else if let Some((f, _)) = &flag {
            *f
        } else if trusted {
            DeviceState::Offline
        } else if in_roster.is_some() && !revoked {
            DeviceState::Available
        } else if revoked {
            DeviceState::Unpaired
        } else {
            DeviceState::Offline
        };

        let note = flag
            .and_then(|(_, n)| n)
            .or_else(|| revoked.then(|| "Trust revoked".to_string()));

        let endpoint = in_roster
            .as_ref()
            .and_then(|r| r.endpoint().map(|(ip, p)| format!("{ip}:{p}")))
            .or_else(|| record.as_ref().and_then(|r| r.last_endpoint.clone()));

        Some(DeviceView {
            device_id: device_id.to_string(),
            name: record
                .as_ref()
                .map(|r| r.name.clone())
                .or_else(|| in_roster.as_ref().map(|r| r.name.clone()))
                .unwrap_or_else(|| "Unknown".into()),
            platform: record
                .as_ref()
                .map(|r| r.platform.clone())
                .or_else(|| in_roster.as_ref().map(|r| r.platform.clone()))
                .unwrap_or_default(),
            state,
            endpoint,
            last_seen: record
                .as_ref()
                .map(|r| r.last_seen)
                .unwrap_or_else(chrono_now),
            last_connected_at: record.as_ref().map(|r| r.last_connected_at).unwrap_or(0),
            capabilities: record
                .as_ref()
                .map(|r| r.capabilities.clone())
                .or_else(|| in_roster.as_ref().map(|r| r.capabilities.clone()))
                .unwrap_or_default(),
            protocol_version: record.as_ref().map(|r| r.protocol_version).unwrap_or(1),
            note,
            paired: trusted,
        })
    }

    // ---------- clipboard ----------

    /// How many clipboard items this session received with nobody listening.
    /// The peer is not told when an item is dropped, so this counter is the only
    /// thing that distinguishes "nobody wanted it" from "it never arrived".
    pub fn unrouted_clipboard(&self, device_id: &str) -> u64 {
        self.shared
            .lock()
            .ok()
            .and_then(|s| s.replies.get(device_id).map(|r| r.unrouted_clip))
            .unwrap_or(0)
    }

    /// Take the latest admissible clipboard payload received from `device_id`.
    ///
    /// The payload's text never leaves this process, never enters a log line, and
    /// never rides `RuntimeEvent`. The application-level clipboard engine reads it
    /// directly from here to hand to the platform's clipboard bridge.
    pub fn take_clipboard(&self, device_id: &str) -> Option<ClipboardSetPayload> {
        let mut s = self.shared.lock().ok()?;
        s.incoming_clips.remove(device_id)
    }

    /// Put one clipboard item on the wire to an already-authenticated peer.
    ///
    /// Refused outright when the text is over the sync bound, when the peer is not
    /// connected, or when it never advertised `clipboard` - all before anything is
    /// queued, so a caller learns the item did not go rather than waiting for an
    /// echo that will never come. The bound is measured against the text as well as
    /// against the payload's own claim, because a claim this side wrote could still
    /// be wrong about its own body and a frame over `MAX_CONTROL_FRAME` is a
    /// session-ending framing error, which is not what a too-long clipboard is.
    ///
    /// `try_send` and never `await`: this can be called from the task that reads
    /// the socket, and blocking there stalls heartbeats.
    pub fn send_clipboard(&self, device_id: &str, p: &ClipboardSetPayload) -> Result<()> {
        if p.bytes > CLIPBOARD_TEXT_MAX || p.text.len() as u64 > CLIPBOARD_TEXT_MAX {
            return Err(NetError::Denied("clipboard text is over the sync bound".into()));
        }
        if !self.peer_advertises(device_id, "clipboard") {
            return Err(NetError::Denied("that device does not support clipboard sync".into()));
        }
        let tx = {
            let Ok(s) = self.shared.lock() else {
                return Err(NetError::State("endpoint lock poisoned".into()));
            };
            let a = s
                .senders
                .get(device_id)
                .ok_or_else(|| NetError::Denied("no live session to that device".into()))?;
            a.tx.clone()
        };
        let env = Envelope::new(
            MessageType::ClipboardSet,
            format!("clip-{device_id}-{}", p.rev),
            Self::now_ms(),
            serde_json::to_value(p).map_err(NetError::Json)?,
        );
        tx.try_send(env)
            .map_err(|_| NetError::Denied("the clipboard queue is full".into()))
    }

    /// Read and drain all incoming notifications currently queued for a peer.
    pub fn take_notifications(&self, device_id: &str) -> Vec<NotifyPushPayload> {
        let Ok(mut s) = self.shared.lock() else {
            return Vec::new();
        };
        s.incoming_notifications
            .remove(device_id)
            .map(|q| q.into_iter().collect())
            .unwrap_or_default()
    }

    /// Read the next pending incoming notification for a peer, if any.
    pub fn pop_notification(&self, device_id: &str) -> Option<NotifyPushPayload> {
        let mut s = self.shared.lock().ok()?;
        s.incoming_notifications.get_mut(device_id)?.pop_front()
    }

    /// Read and drain all incoming notification actions currently queued for a peer.
    pub fn take_notification_actions(&self, device_id: &str) -> Vec<NotifyActionPayload> {
        let Ok(mut s) = self.shared.lock() else {
            return Vec::new();
        };
        s.incoming_notification_actions
            .remove(device_id)
            .map(|q| q.into_iter().collect())
            .unwrap_or_default()
    }

    /// Read the next pending incoming notification action for a peer, if any.
    pub fn pop_notification_action(&self, device_id: &str) -> Option<NotifyActionPayload> {
        let mut s = self.shared.lock().ok()?;
        s.incoming_notification_actions.get_mut(device_id)?.pop_front()
    }

    /// Send a notification push payload to an authenticated peer.
    pub fn send_notification_push(&self, device_id: &str, p: &NotifyPushPayload) -> Result<()> {
        p.validate()
            .map_err(|e| NetError::Denied(format!("invalid notification payload: {e}")))?;
        if !self.peer_advertises(device_id, "notifications") {
            return Err(NetError::Denied(
                "that device does not support notifications".into(),
            ));
        }
        let tx = {
            let Ok(s) = self.shared.lock() else {
                return Err(NetError::State("endpoint lock poisoned".into()));
            };
            let a = s
                .senders
                .get(device_id)
                .ok_or_else(|| NetError::Denied("no live session to that device".into()))?;
            a.tx.clone()
        };
        let payload_val = serde_json::to_value(p).map_err(NetError::Json)?;
        let env = Envelope::new(
            MessageType::NotifyPush,
            p.id.clone(),
            p.posted_at,
            payload_val,
        );
        let serialized_len = serde_json::to_vec(&env).map_err(NetError::Json)?.len();
        if serialized_len > NOTIFY_FRAME_MAX {
            return Err(NetError::Denied(format!(
                "notification frame serialized size ({serialized_len}) exceeds NOTIFY_FRAME_MAX ({NOTIFY_FRAME_MAX})"
            )));
        }
        tx.try_send(env)
            .map_err(|_| NetError::Denied("the notification queue is full".into()))
    }

    /// Send a notification action payload to an authenticated peer.
    pub fn send_notification_action(&self, device_id: &str, p: &NotifyActionPayload) -> Result<()> {
        p.validate()
            .map_err(|e| NetError::Denied(format!("invalid notification action: {e}")))?;
        if !self.peer_advertises(device_id, "notifications") {
            return Err(NetError::Denied(
                "that device does not support notifications".into(),
            ));
        }
        let tx = {
            let Ok(s) = self.shared.lock() else {
                return Err(NetError::State("endpoint lock poisoned".into()));
            };
            let a = s
                .senders
                .get(device_id)
                .ok_or_else(|| NetError::Denied("no live session to that device".into()))?;
            a.tx.clone()
        };
        let payload_val = serde_json::to_value(p).map_err(NetError::Json)?;
        let env = Envelope::new(
            MessageType::NotifyAction,
            p.notification_id.clone(),
            p.ts,
            payload_val,
        );
        let serialized_len = serde_json::to_vec(&env).map_err(NetError::Json)?.len();
        if serialized_len > NOTIFY_FRAME_MAX {
            return Err(NetError::Denied(format!(
                "notification action frame serialized size ({serialized_len}) exceeds NOTIFY_FRAME_MAX ({NOTIFY_FRAME_MAX})"
            )));
        }
        tx.try_send(env)
            .map_err(|_| NetError::Denied("the notification queue is full".into()))
    }

    /// Capability gating, which the protocol has never actually done. Discovery
    /// strings are presence, not trust (ADR-0008), so this reads what the peer
    /// said about itself *on its authenticated session*, never an advertisement:
    /// `list_devices()` takes the capability list from the device record that
    /// pairing wrote, and falls back to the mDNS roster only where no record
    /// exists - and a peer with no record has no live session to send to anyway.
    fn peer_advertises(&self, device_id: &str, capability: &str) -> bool {
        self.list_devices()
            .into_iter()
            .find(|d| d.device_id == device_id)
            .map(|d| d.capabilities.iter().any(|c| c == capability))
            .unwrap_or(false)
    }

    // ---------- session bookkeeping ----------

    fn register_session(&self, live: LiveSession, endpoint: Option<&str>, direction: &str) {
        let (tx, rx) = mpsc::channel::<Envelope>(CONTROL_QUEUE_DEPTH);
        let (dtx, drx) = mpsc::channel::<Chunk>(DATA_QUEUE_DEPTH);
        let (frame_tx, frame_rx) = mpsc::channel::<OutFrame>(DATA_QUEUE_DEPTH);
        let (oreply, ireply) = mpsc::channel::<Inbound>(CONTROL_QUEUE_DEPTH);
        let id = live.device_id.clone();
        let sid = live.session_id.clone();
        let old_tx = {
            let Ok(mut s) = self.shared.lock() else {
                return;
            };
            let old = s.senders.insert(id.clone(), Active { tx, frame_tx });
            s.sessions.insert(live);
            s.flags.remove(&id);
            s.pairing.remove(&id);
            s.pending_rx.insert(id.clone(), rx);
            s.data.insert(
                id.clone(),
                DataSink {
                    tx: dtx,
                    dropped: 0,
                    to_transfer: false,
                },
            );
            s.pending_data_rx.insert(id.clone(), drx);
            s.pending_frame_rx.insert(id.clone(), frame_rx);
            s.replies.insert(
                id.clone(),
                ReplySink {
                    tx: oreply,
                    dropped: 0,
                    unrouted_clip: 0,
                },
            );
            s.pending_reply_rx.insert(id.clone(), ireply);
            old
        };
        if let Some(old) = old_tx {
            drop(old.tx); // retire the previous session's writer
        }
        if let (Some(ep), Ok(store)) = (endpoint, self.node.store.lock()) {
            let _ = store.mark_connected(&id, chrono_now(), Some(ep));
        }
        let now = Self::now_ms();
        self.trace(&sid, &id, direction, "register", |t| {
            t.registered_at_ms = Some(now)
        });
        self.emit_view_for(&id);
    }

    /// Own the socket for the life of an authenticated session: send pings,
    /// answer the peer's pings, and retire the session when either side stops
    /// speaking. The socket is the one pairing completed on - no new connection
    /// is ever needed for heartbeat traffic.
    async fn serve_live<S>(
        &self,
        mut session: Session<S>,
        device_id: String,
        session_id: String,
        direction: &str,
    ) where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let id = device_id;
        let sid = session_id;
        let rx = match self.shared.lock() {
            Ok(mut s) => s.pending_rx.remove(&id),
            Err(_) => None,
        };
        let Some(mut rx) = rx else {
            self.trace_close(&sid, "no_registered_writer", "local");
            return;
        };
        // The outbound frame queue belongs to this task alone. A transfer that
        // wants to send bytes or its own control frames writes into the matching
        // sender, never to here.
        let frame_rx = match self.shared.lock() {
            Ok(mut s) => s.pending_frame_rx.remove(&id),
            Err(_) => None,
        };
        let Some(mut frame_rx) = frame_rx else {
            self.trace_close(&sid, "no_frame_writer", "local");
            return;
        };
        self.trace(&sid, &id, direction, "serve_start", |_| {});
        let mut ticker = tokio::time::interval(Duration::from_millis(HEARTBEAT_INTERVAL_MS));
        loop {
            tokio::select! {
                biased;
                m = rx.recv() => {
                    let Some(env) = m else { break };
                    if session.send_envelope(&env).await.is_err() { break; }
                }
                f = frame_rx.recv() => {
                    let Some(frame) = f else { break };
                    let sent = match frame {
                        OutFrame::Control(env) => session.send_envelope(&env).await,
                        OutFrame::Data(chunk) => session.send_chunk(&chunk).await,
                    };
                    if sent.is_err() { break; }
                }
                r = session.next_inbound() => {
                    match r {
                        // A data frame is ordinary traffic on an established
                        // session. It is routed, never treated as a broken
                        // envelope, and it counts as liveness like anything else
                        // the peer just spoke.
                        Ok(Inbound::Data(chunk)) => {
                            self.touch(&id, &sid);
                            self.route_data(&sid, &id, direction, chunk);
                        }
                        Ok(Inbound::Control(env)) => match env.kind {
                            MessageType::Pong => {
                                self.trace_beat(&sid, &id, direction, MessageType::Pong, false);
                                self.touch(&id, &sid)
                            }
                            MessageType::Ping => {
                                self.trace_beat(&sid, &id, direction, MessageType::Ping, false);
                                let pong = Heartbeat::pong_envelope(&env.id);
                                if session.send_envelope(&pong).await.is_err() { break; }
                                self.trace_beat(&sid, &id, direction, MessageType::Pong, true);
                                // Anything fresh from the peer is liveness too.
                                self.touch(&id, &sid);
                            }
                            MessageType::Disconnect => {
                                self.trace(&sid, &id, direction, "disconnect_recv", |_| {});
                                self.close_peer(&id, &sid);
                                break;
                            }
                            _ => {
                                self.trace_beat(&sid, &id, direction, env.kind, false);
                                // Hand it to the caller waiting on an answer, if
                                // one took the session's reply queue.
                                self.forward_reply(&sid, &id, direction, env);
                                // Any frame on an authenticated socket is proof of
                                // life, exactly as on Android's read loop.
                                self.touch(&id, &sid);
                            }
                        },
                        // Only a real framing or transport fault reaches here:
                        // an undecodable chunk, an unknown frame kind, an
                        // oversized frame, or the socket dying. All of them end
                        // the session, which is the safe answer to a peer that
                        // is no longer speaking the protocol.
                        Err(_) => { self.close_peer(&id, &sid); break; }
                    }
                }
                _ = ticker.tick() => {
                    if session.send_envelope(&Heartbeat::ping_envelope()).await.is_err() { break; }
                    self.trace_beat(&sid, &id, direction, MessageType::Ping, true);
                }
            }
        }
        self.close_peer(&id, &sid);
    }

    /// Hand one inbound chunk to whoever is consuming data for this peer.
    ///
    /// M0 has no transfer engine yet, so the only honest outcomes are: accepted
    /// into the bounded queue, or refused for a named reason. Refusals are
    /// counted and traced (`data_dropped_no_consumer`, `data_dropped_too_large`,
    /// `data_dropped_queue_full`) so a lost chunk is diagnosable from either
    /// device's log instead of silently gone. Every chunk is counted; a line is
    /// printed for the first one and then once per summary window, matching the
    /// heartbeat policy, so bulk traffic cannot flood the log.
    fn route_data(&self, sid: &str, device_id: &str, direction: &str, chunk: Chunk) {
        const SUMMARY_MS: u64 = 30_000;
        let now = Self::now_ms();
        let line = {
            let Ok(mut s) = self.shared.lock() else {
                return;
            };
            // (accepted, refusal reason, running drop total)
            let mut accepted = false;
            let mut reason = "no_consumer";
            let mut dropped_total = 0u64;
            // Decide where this chunk belongs before borrowing anything mutably,
            // so the two possible destinations cannot overlap.
            let to_transfer = s
                .data
                .get(device_id)
                .map(|d| d.to_transfer)
                .unwrap_or(false);
            let has_sink = s.data.contains_key(device_id);
            if !has_sink {
                // Nothing consumes this session's data at all.
            } else if chunk.data.len() > MAX_ROUTED_CHUNK_BYTES {
                reason = "too_large";
            } else if to_transfer {
                // An incoming transfer owns this session's frames right now. They
                // go into the conversation's own ordered queue, so the file cannot
                // overtake its completion frame.
                match s.replies.get_mut(device_id) {
                    Some(replies) if replies.tx.try_send(Inbound::Data(chunk)).is_ok() => {
                        accepted = true;
                    }
                    Some(replies) => {
                        replies.dropped += 1;
                        dropped_total = replies.dropped;
                        reason = "transfer_queue_full";
                    }
                    None => reason = "no_consumer",
                }
            } else {
                // `has_sink` was checked above.
                let sink = s.data.get_mut(device_id).expect("checked");
                if sink.tx.try_send(chunk).is_err() {
                    reason = "queue_full";
                } else {
                    accepted = true;
                }
            }
            if let Some(sink) = s.data.get_mut(device_id) {
                if !accepted {
                    sink.dropped += 1;
                }
                if dropped_total == 0 {
                    dropped_total = sink.dropped;
                }
            }
            let local = self.node.device_id();
            let t = s.traces.entry(sid.to_string()).or_insert_with(|| {
                SessionTrace::new(
                    sid.to_string(),
                    local,
                    device_id.to_string(),
                    direction,
                    now,
                )
            });
            let event = if accepted {
                let before = t.data_recv;
                t.data_recv += 1;
                t.last_in_ms = Some(now);
                let due = before == 0 || now.saturating_sub(t.last_summary_ms) >= SUMMARY_MS;
                if due {
                    t.last_summary_ms = now;
                }
                due.then(|| "data_recv".to_string())
            } else {
                let before = t.data_dropped;
                t.data_dropped = dropped_total.max(before + 1);
                (before == 0).then(|| format!("data_dropped_{reason}"))
            };
            event.map(|e| t.line(&e, now))
        };
        if let Some(line) = line {
            eprintln!("{line}");
        }
    }

    /// Pass a control frame the heartbeat arms did not consume to the caller that
    /// is waiting on it, and publish the kinds an application must act on.
    ///
    /// A clipboard item is published and returns: it belongs to no transfer
    /// conversation, and a frame a transfer did not ask for is what its reader
    /// calls a corrupt transfer. An offer is likewise published instead of queued,
    /// while a cancellation is published *and* queued, because the sender waiting on
    /// that stream still has to see the frame that ended it.
    ///
    /// `try_send`, never `send().await`: this runs on the task that reads the
    /// socket, and parking there would stop the session from answering pings. If
    /// the queue is full the frame is counted and dropped, and the waiting
    /// transfer reports a timeout instead of this task silently stalling.
    ///
    /// An offer is published whether or not anything is reading the queue: the
    /// decision belongs to a human, and the frame itself is not consumed by the
    /// event, so a later receiver still sees the rest of the conversation.
    fn forward_reply(&self, sid: &str, device_id: &str, direction: &str, env: Envelope) {
        let kind = env.kind;
        if kind == MessageType::ClipboardSet {
            // Routed to the application and *not* queued as a reply. A clipboard
            // item is not part of any transfer conversation, and the transfer's
            // catch-all reads anything it did not ask for as a corrupt transfer -
            // which is how a clipboard push would fail a file moving in the other
            // direction. Same shape as TransferBegin below, for the same reason.
            self.publish_clipboard(sid, device_id, &env);
            return;
        } else if kind == MessageType::NotifyPush {
            self.publish_notification(sid, device_id, env);
            return;
        } else if kind == MessageType::NotifyAction {
            self.publish_notification_action(sid, device_id, env);
            return;
        } else if kind == MessageType::TransferBegin {
            // The offer is delivered to the application, once. It is not queued as
            // well: a receiver is handed the announced payload explicitly, and a
            // frame it has already been told about must not come back later looking
            // like a second transfer.
            self.publish_offer(device_id, &env);
            return;
        } else if kind == MessageType::TransferCancel {
            self.publish_cancel(device_id, &env);
        }
        let dropped = {
            let Ok(mut s) = self.shared.lock() else {
                return;
            };
            match s.replies.get_mut(device_id) {
                Some(sink) if sink.tx.try_send(Inbound::Control(env)).is_ok() => {
                    s.traces
                        .entry(sid.to_string())
                        .or_insert_with(|| {
                            SessionTrace::new(
                                sid.to_string(),
                                self.node.device_id(),
                                device_id.to_string(),
                                direction,
                                Self::now_ms(),
                            )
                        })
                        .last_in_ms = Some(Self::now_ms());
                    return;
                }
                Some(sink) => {
                    sink.dropped += 1;
                    sink.dropped
                }
                None => return,
            }
        };
        if dropped == 1 {
            eprintln!(
                "udb-session ts={} sid={sid} peer={device_id} dir={direction} ev=reply_dropped_queue_full dropped={dropped}",
                Self::now_ms()
            );
        }
    }

    /// Hand the peer's clipboard claim to the application. The digest in here is
    /// what the sender says it is, but only once it has been checked to look like
    /// one: it is the single field of this line a peer can type into, and a claim
    /// with a newline in it would otherwise make one payload two log lines and one
    /// event a renderer has no reason to distrust. The text is not forwarded at
    /// all, so nothing else this event touches can carry content into a log or a
    /// renderer.
    fn publish_clipboard(&self, sid: &str, device_id: &str, env: &Envelope) {
        let now = Self::now_ms();
        let Some(p) = parse_clipboard_receive(&env.payload) else {
            // `-` for the fields a payload that will not parse cannot supply, in
            // the same way the session trace marks an event that has not happened.
            eprintln!(
                "{}",
                clip_log_line(now, sid, device_id, "refused", 0, 0, "-", Some("malformed"))
            );
            return;
        };
        // Every gate that has to be passed before a peer's claim is written or
        // published, in one place, so the answer to "can this reach a log?" is a
        // function rather than a reading comprehension exercise.
        match classify_clip_receive(now, sid, device_id, &p) {
            ClipReceive::Refused { line } => {
                // The refusal is the whole output: no echo of what the payload got
                // wrong, and no event for the application to act on.
                eprintln!("{line}");
            }
            ClipReceive::Publish {
                rev,
                sha256,
                bytes,
                sensitive,
            } => {
                if let Ok(mut s) = self.shared.lock() {
                    s.incoming_clips.insert(device_id.to_string(), p);
                }
                // Only once something has actually taken it. An event that reached no
                // listener is a drop, and a drop this side refuses to count is the
                // shape `41ecddb` removed from the transfer-offer path.
                let delivered = self.emit(RuntimeEvent::ClipboardReceived {
                    device_id: device_id.to_string(),
                    rev,
                    sha256: sha256.clone(),
                    bytes,
                    sensitive,
                });
                if delivered {
                    eprintln!(
                        "{}",
                        clip_log_line(now, sid, device_id, "received", rev, bytes, &sha256, None)
                    );
                } else {
                    if let Ok(mut s) = self.shared.lock() {
                        s.incoming_clips.remove(device_id);
                    }
                    self.count_unrouted_clip(device_id);
                    eprintln!(
                        "{}",
                        clip_log_line(
                            now,
                            sid,
                            device_id,
                            "dropped",
                            rev,
                            bytes,
                            &sha256,
                            Some("no_subscriber"),
                        )
                    );
                }
            }
        }
    }

    /// Record one clipboard item that arrived while nothing in this process was
    /// listening. The total is read back through [`Endpoint::unrouted_clipboard`];
    /// the log line says the item went, this says how many have gone.
    fn count_unrouted_clip(&self, device_id: &str) {
        let Ok(mut s) = self.shared.lock() else {
            return;
        };
        if let Some(sink) = s.replies.get_mut(device_id) {
            sink.unrouted_clip += 1;
        }
    }

    /// Process and queue an incoming notification push from an authenticated peer.
    /// Zero notification plaintext (title, body, text) is ever passed to RuntimeEvent
    /// or written to session logs.
    fn publish_notification(&self, sid: &str, device_id: &str, env: Envelope) {
        let now = Self::now_ms();
        let serialized_len = match serde_json::to_vec(&env) {
            Ok(v) => v.len(),
            Err(e) => {
                eprintln!(
                    "udb-notif ts={now} sid={sid} peer={device_id} ev=notification_dropped reason=malformed err={e}"
                );
                return;
            }
        };
        if serialized_len > NOTIFY_FRAME_MAX {
            eprintln!(
                "udb-notif ts={now} sid={sid} peer={device_id} ev=notification_dropped reason=payload_too_large bytes={serialized_len}"
            );
            return;
        }

        let p: NotifyPushPayload = match serde_json::from_value(env.payload) {
            Ok(v) => v,
            Err(e) => {
                eprintln!(
                    "udb-notif ts={now} sid={sid} peer={device_id} ev=notification_dropped reason=malformed err={e}"
                );
                return;
            }
        };

        if let Err(e) = p.validate() {
            eprintln!(
                "udb-notif ts={now} sid={sid} peer={device_id} ev=notification_dropped reason=validation_failed err={e}"
            );
            return;
        }

        let id = p.id.clone();
        let key_hash = p.key_hash.clone();
        let generation = p.generation;
        let pkg = p.pkg.clone();
        let app_name = p.app_name.clone();

        if let Ok(mut s) = self.shared.lock() {
            let queue = s.incoming_notifications.entry(device_id.to_string()).or_default();
            if queue.len() >= 100 {
                queue.pop_front();
            }
            queue.push_back(p);
        }

        let delivered = self.emit(RuntimeEvent::NotificationReceived {
            device_id: device_id.to_string(),
            id: id.clone(),
            key_hash: key_hash.clone(),
            generation,
            pkg: pkg.clone(),
            app_name: app_name.clone(),
        });

        if delivered {
            eprintln!(
                "udb-notif ts={now} sid={sid} peer={device_id} ev=notification_received id={id} key_hash={key_hash} gen={generation} pkg={pkg}"
            );
        } else {
            eprintln!(
                "udb-notif ts={now} sid={sid} peer={device_id} ev=notification_received_no_sub id={id} key_hash={key_hash} gen={generation} pkg={pkg}"
            );
        }
    }

    /// Process and queue an incoming notification action from an authenticated peer.
    /// Zero reply plaintext is ever passed to RuntimeEvent or written to session logs.
    fn publish_notification_action(&self, sid: &str, device_id: &str, env: Envelope) {
        let now = Self::now_ms();
        let serialized_len = match serde_json::to_vec(&env) {
            Ok(v) => v.len(),
            Err(e) => {
                eprintln!(
                    "udb-notif ts={now} sid={sid} peer={device_id} ev=action_dropped reason=malformed err={e}"
                );
                return;
            }
        };
        if serialized_len > NOTIFY_FRAME_MAX {
            eprintln!(
                "udb-notif ts={now} sid={sid} peer={device_id} ev=action_dropped reason=payload_too_large bytes={serialized_len}"
            );
            return;
        }

        let p: NotifyActionPayload = match serde_json::from_value(env.payload) {
            Ok(v) => v,
            Err(e) => {
                eprintln!(
                    "udb-notif ts={now} sid={sid} peer={device_id} ev=action_dropped reason=malformed err={e}"
                );
                return;
            }
        };

        if let Err(e) = p.validate() {
            eprintln!(
                "udb-notif ts={now} sid={sid} peer={device_id} ev=action_dropped reason=validation_failed err={e}"
            );
            return;
        }

        let notif_id = p.notification_id.clone();
        let key_hash = p.key_hash.clone();
        let generation = p.generation;
        let action_type = p.action_type.clone();
        let action_id = p.action_id.clone();

        if let Ok(mut s) = self.shared.lock() {
            let queue = s.incoming_notification_actions.entry(device_id.to_string()).or_default();
            if queue.len() >= 100 {
                queue.pop_front();
            }
            queue.push_back(p);
        }

        let delivered = self.emit(RuntimeEvent::NotificationActionReceived {
            device_id: device_id.to_string(),
            notification_id: notif_id.clone(),
            key_hash: key_hash.clone(),
            generation,
            action_type: action_type.clone(),
            action_id: action_id.clone(),
        });

        if delivered {
            eprintln!(
                "udb-notif ts={now} sid={sid} peer={device_id} ev=action_received notif_id={notif_id} key_hash={key_hash} gen={generation} type={action_type}"
            );
        } else {
            eprintln!(
                "udb-notif ts={now} sid={sid} peer={device_id} ev=action_received_no_sub notif_id={notif_id} key_hash={key_hash} gen={generation} type={action_type}"
            );
        }
    }

    /// Hand the sender's claim to the application, unchanged and unverified. The
    /// name and size in here are what the peer says they are; the UI shows them so
    /// the user can judge, and the receiver checks them against the bytes that
    /// actually arrive.
    fn publish_offer(&self, device_id: &str, env: &Envelope) {
        let Ok(p) = serde_json::from_value::<TransferBeginPayload>(env.payload.clone()) else {
            eprintln!(
                "udb-transfer ts={} peer={device_id} ev=malformed_begin",
                Self::now_ms()
            );
            return;
        };
        self.emit(RuntimeEvent::TransferOffered {
            device_id: device_id.to_string(),
            stream_id: p.stream_id,
            name: p.name,
            size: p.size,
            chunk_size: p.chunk_size,
            file_sha256: p.file_sha256,
            resume_from: p.resume_from,
        });
    }

    fn publish_cancel(&self, device_id: &str, env: &Envelope) {
        let Some(stream_id) = env.payload.get("stream_id").and_then(|v| v.as_u64()) else {
            return;
        };
        self.emit(RuntimeEvent::TransferCancelled {
            device_id: device_id.to_string(),
            stream_id,
        });
    }

    /// Take the incoming half of a transfer conversation: the session's reply
    /// queue, and sole say over where its data frames go.
    ///
    /// While this is held, inbound chunks are routed into the same ordered queue
    /// as the conversation's control frames, so a file's data cannot pass its own
    /// `transfer_complete`. Taking it also takes the outbound seam's queue, which
    /// is what makes "one transfer conversation per session at a time" a fact: a
    /// second caller - in either direction - gets `None`.
    pub async fn transfer_receiver(self: &Arc<Self>, device_id: &str) -> Option<SessionIo> {
        let frame_tx = {
            let Ok(s) = self.shared.lock() else {
                return None;
            };
            let a = s.senders.get(device_id)?;
            a.frame_tx.clone()
        };
        let claimed_routing = {
            let Ok(mut s) = self.shared.lock() else {
                return None;
            };
            match s.data.get_mut(device_id) {
                Some(sink) => {
                    sink.to_transfer = true;
                    true
                }
                None => false,
            }
        };
        if !claimed_routing {
            return None;
        }
        let reply_rx = {
            let Ok(mut s) = self.shared.lock() else {
                return None;
            };
            s.pending_reply_rx.remove(device_id)
        };
        let Some(reply_rx) = reply_rx else {
            // Nothing to read from: give the routing back exactly as we found it.
            if let Ok(mut s) = self.shared.lock() {
                if let Some(sink) = s.data.get_mut(device_id) {
                    sink.to_transfer = false;
                }
            }
            return None;
        };
        Some(SessionIo {
            endpoint: Arc::clone(self),
            device_id: device_id.to_string(),
            frame_tx,
            reply_rx: Some(reply_rx),
            owns_incoming: true,
        })
    }

    /// Take the transfer conversation for a live session, or `None` when no
    /// session is live or another transfer already holds it.
    ///
    /// The returned value owns the session's reply queue for as long as it lives,
    /// which is what makes "one transfer at a time per session" a fact rather than
    /// a convention: a second caller gets `None` instead of splitting one reply
    /// stream between two conversations. Returning it puts the queue back, so the
    /// next transfer on the same session works.
    pub async fn transfer_io(self: &Arc<Self>, device_id: &str) -> Option<SessionIo> {
        let frame_tx = {
            let Ok(s) = self.shared.lock() else {
                return None;
            };
            let a = s.senders.get(device_id)?;
            a.frame_tx.clone()
        };
        let reply_rx = {
            let Ok(mut s) = self.shared.lock() else {
                return None;
            };
            s.pending_reply_rx.remove(device_id)
        }?;
        Some(SessionIo {
            endpoint: Arc::clone(self),
            device_id: device_id.to_string(),
            frame_tx,
            reply_rx: Some(reply_rx),
            owns_incoming: false,
        })
    }

    /// Take the inbound data-frame receiver for a peer, handed over when the
    /// session was registered. This is the seam a data consumer (M1 onward) uses;
    /// taking it means this side is the one applying backpressure.
    pub async fn data_frames(&self, device_id: &str) -> Option<mpsc::Receiver<Chunk>> {
        let parked = {
            let Ok(mut s) = self.shared.lock() else {
                return None;
            };
            s.pending_data_rx.remove(device_id)
        };
        if parked.is_some() {
            return parked;
        }
        // Already handed over once: a second taker would race the first consumer,
        // so refuse rather than split the stream between two readers.
        None
    }

    fn touch(&self, device_id: &str, session_id: &str) {
        let Ok(mut s) = self.shared.lock() else {
            return;
        };
        if let Some(mut sess) = s.sessions.remove(device_id) {
            if sess.session_id == session_id {
                sess.last_seen_beat = Instant::now();
                s.sessions.insert(sess);
            }
        }
    }

    fn close_live(&self, device_id: &str) {
        if let Ok(mut s) = self.shared.lock() {
            if let Some(a) = s.senders.remove(device_id) {
                drop(a.tx);
            }
            // Release both parked receivers and the data sink. Dropping the sink
            // closes the consumer's channel, so a transfer in progress learns the
            // session is gone instead of waiting on a queue that will never fill.
            // Dropping the reply sink matters the same way: the next `recv` on a
            // transfer's seam returns closed, which releases its chunk sender and
            // lets the serving task exit.
            s.sessions.remove(device_id);
            s.data.remove(device_id);
            s.pending_data_rx.remove(device_id);
            s.pending_rx.remove(device_id);
            s.pending_frame_rx.remove(device_id);
            s.replies.remove(device_id);
            s.pending_reply_rx.remove(device_id);
            s.incoming_clips.remove(device_id);
            s.incoming_notifications.remove(device_id);
            s.incoming_notification_actions.remove(device_id);
        }
    }

    /// A live session ended because we (locally) decided to close it.
    fn close_local(&self, device_id: &str, state: DeviceState, note: Option<String>) {
        let sid = self.session_id_of(device_id);
        self.close_live(device_id);
        self.set_flag(device_id, state, note.clone());
        if let Some(sid) = sid {
            self.trace_close(&sid, note.as_deref().unwrap_or("closed locally"), "local");
        }
        self.emit_view_for(device_id);
    }

    /// The session id currently held for a peer, if any.
    fn session_id_of(&self, device_id: &str) -> Option<String> {
        self.shared
            .lock()
            .ok()
            .and_then(|s| s.sessions.get(device_id).map(|x| x.session_id.clone()))
    }

    /// The peer dropped or the socket died. Only acts if this task still owns
    /// the current session for that device, so a superseded session cannot tear
    /// down a newer one.
    fn close_peer(&self, device_id: &str, session_id: &str) {
        let owned = {
            let Ok(mut s) = self.shared.lock() else {
                return;
            };
            if s.sessions
                .get(device_id)
                .map(|x| x.session_id == session_id)
                .unwrap_or(false)
            {
                s.senders.remove(device_id);
                s.sessions.remove(device_id);
                s.data.remove(device_id);
                s.pending_data_rx.remove(device_id);
                s.pending_rx.remove(device_id);
                s.pending_frame_rx.remove(device_id);
                s.replies.remove(device_id);
                s.pending_reply_rx.remove(device_id);
                true
            } else {
                false
            }
        };
        if owned {
            self.trace_close(session_id, "peer_socket_closed", "peer");
            self.set_flag(
                device_id,
                DeviceState::Offline,
                Some("Peer disconnected".into()),
            );
            self.emit_view_for(device_id);
        }
    }

    // ---------- small state helpers ----------

    /// Record a non-live state for a device and publish the row, so a failed
    /// connect is visible in the list and not only in the command's error.
    fn flag_device(&self, device_id: &str, state: DeviceState, note: Option<String>) {
        self.set_flag(device_id, state, note);
        self.emit_view_for(device_id);
    }

    fn set_flag(&self, device_id: &str, state: DeviceState, note: Option<String>) {
        if let Ok(mut s) = self.shared.lock() {
            s.flags.insert(device_id.to_string(), (state, note));
        }
    }

    fn set_pairing_state(&self, peer: &PeerInfo, state: DeviceState) {
        if let Ok(mut s) = self.shared.lock() {
            s.pairing.insert(peer.device_id.clone(), state);
        }
        self.emit_view_for(&peer.device_id);
    }

    fn clear_pairing_for(&self, engine: &PairEngine) {
        if let Some(peer) = engine.peer_info() {
            if let Ok(mut s) = self.shared.lock() {
                s.pairing.remove(&peer.device_id);
            }
            self.emit_view_for(&peer.device_id);
        }
    }

    fn record_pair_failure(&self, peer_ip: &str) {
        let now = chrono_now() as u64;
        if let Ok(mut s) = self.shared.lock() {
            s.registry.record_failure(peer_ip, now);
        }
    }

    /// Wall-clock milliseconds since the epoch, so the peer's log lines up with
    /// this one. Not a monotonic clock: those cannot be compared across devices.
    fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64
    }

    /// Record one session lifecycle step and print it. The event names, field
    /// order and `udb-session` tag match `SessionRuntime.kt`, so one session can
    /// be grepped out of both devices' logs by its `sid=`.
    fn trace(
        &self,
        sid: &str,
        peer: &str,
        direction: &str,
        event: &str,
        f: impl FnOnce(&mut SessionTrace),
    ) {
        let now = Self::now_ms();
        let line = {
            let Ok(mut s) = self.shared.lock() else {
                return;
            };
            let local = self.node.device_id();
            let t = s.traces.entry(sid.to_string()).or_insert_with(|| {
                SessionTrace::new(sid.to_string(), local, peer.to_string(), direction, now)
            });
            f(t);
            t.line(event, now)
        };
        eprintln!("{line}");
    }

    /// Carry a pairing-sid record onto the session id it produced, so the whole
    /// life of one connection is greppable under either name.
    fn trace_rekey(&self, from: &str, to: &str, peer: &str, direction: &str, event: &str) {
        let now = Self::now_ms();
        let line = {
            let Ok(mut s) = self.shared.lock() else {
                return;
            };
            let local = self.node.device_id();
            let mut t = s.traces.remove(from).unwrap_or_else(|| {
                SessionTrace::new(to.to_string(), local, peer.to_string(), direction, now)
            });
            t.session_id = to.to_string();
            let line = t.line(event, now);
            s.traces.insert(to.to_string(), t);
            line
        };
        eprintln!("{line}");
    }

    /// Count one heartbeat frame. Prints the first of each kind, then one summary
    /// line per window, so every beat is counted without one line per beat.
    fn trace_beat(&self, sid: &str, peer: &str, direction: &str, kind: MessageType, sent: bool) {
        const SUMMARY_MS: u64 = 30_000;
        let now = Self::now_ms();
        let line = {
            let Ok(mut s) = self.shared.lock() else {
                return;
            };
            let local = self.node.device_id();
            let t = s.traces.entry(sid.to_string()).or_insert_with(|| {
                SessionTrace::new(sid.to_string(), local, peer.to_string(), direction, now)
            });
            let (before, event) = match (kind, sent) {
                (MessageType::Ping, true) => {
                    t.last_out_ms = Some(now);
                    let b = t.ping_sent;
                    t.ping_sent += 1;
                    (b, "ping_sent")
                }
                (MessageType::Ping, false) => {
                    t.last_in_ms = Some(now);
                    let b = t.ping_recv;
                    t.ping_recv += 1;
                    (b, "ping_recv")
                }
                (MessageType::Pong, true) => {
                    t.last_out_ms = Some(now);
                    let b = t.pong_sent;
                    t.pong_sent += 1;
                    (b, "pong_sent")
                }
                (MessageType::Pong, false) => {
                    t.last_in_ms = Some(now);
                    let b = t.pong_recv;
                    t.pong_recv += 1;
                    (b, "pong_recv")
                }
                _ => return,
            };
            if before == 0 {
                Some(t.line(event, now))
            } else if now.saturating_sub(t.last_summary_ms) >= SUMMARY_MS {
                t.last_summary_ms = now;
                Some(t.line("hb_summary", now))
            } else {
                None
            }
        };
        if let Some(line) = line {
            eprintln!("{line}");
        }
    }

    /// Drop a finished session's record after printing it, so the table cannot
    /// grow across many reconnects.
    fn trace_close(&self, sid: &str, reason: &str, side: &str) {
        let now = Self::now_ms();
        let line = {
            let Ok(mut s) = self.shared.lock() else {
                return;
            };
            match s.traces.get_mut(sid) {
                Some(t) => {
                    t.closed_at_ms = Some(now);
                    t.socket_open = false;
                    t.close_reason = Some(reason.to_string());
                    t.close_side = Some(side.to_string());
                    t.line("closed", now)
                }
                None => return,
            }
        };
        eprintln!("{line}");
        if let Ok(mut s) = self.shared.lock() {
            s.traces.remove(sid);
        }
    }

    /// Publish why a pairing run stopped, before the connection is torn down.
    /// Only coarse, local facts leave this function: the pairing session id
    /// (already in the QR code), the engine phase, the inbound frame type, the
    /// peer's device id once known, and a coarse code. The pairing secret,
    /// SPAKE2+ material and certificate bytes never appear here, and nothing is
    /// sent to the peer from it.
    fn fail_pairing(
        &self,
        engine: &PairEngine,
        peer_ip: &str,
        message_type: MessageType,
        code: &str,
    ) {
        let device_id = engine.peer_info().map(|p| p.device_id);
        self.fail_pairing_at(
            engine.sid(),
            engine.phase_name(),
            device_id,
            peer_ip,
            message_type,
            code,
        );
    }

    /// Same, for a failure with no inbound frame (timeout or the socket closing).
    fn fail_pairing_no_message(&self, engine: &PairEngine, peer_ip: &str, code: &str) {
        self.fail_pairing(engine, peer_ip, MessageType::Unknown, code);
    }

    /// Same, for a run that died before an engine existed (the offer was
    /// expired, unknown or refused at construction).
    fn fail_pairing_offer(&self, sid: &str, peer_ip: &str, message_type: MessageType, code: &str) {
        self.fail_pairing_at(sid, "pre_engine", None, peer_ip, message_type, code);
    }

    fn fail_pairing_at(
        &self,
        sid: &str,
        phase: &str,
        device_id: Option<String>,
        peer_ip: &str,
        message_type: MessageType,
        code: &str,
    ) {
        self.emit(RuntimeEvent::PairingFailed {
            session_id: sid.to_string(),
            device_id,
            phase: phase.to_string(),
            message_type: message_type_name(message_type).to_string(),
            code: code.to_string(),
        });
        self.record_pair_failure(peer_ip);
    }

    /// Persist a finished pairing. Kept synchronous so the store mutex guard
    /// never lives inside an async generator (which would make the caller's
    /// future non-`Send`).
    fn commit_outcome(&self, outcome: &PairedOutcome) -> Result<()> {
        let store = self
            .node
            .store
            .lock()
            .map_err(|_| NetError::State("store poisoned".into()))?;
        commit_paired(&store, outcome, chrono_now())
    }

    /// The generic pairing driver used by both roles. `engine.start()` seeds the
    /// outbox (a claimant sends `pair_begin`; a verifier starts empty). Local
    /// consent is sourced from the UI, so nothing pairs without approval.
    /// `direction` names which side opened the socket, for the session trace.
    async fn drive_pairing<S>(
        self: &Arc<Self>,
        session: &mut Session<S>,
        engine: &mut PairEngine,
        peer_ip: &str,
        direction: &str,
    ) -> Result<PairedOutcome>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let psid = engine.sid().to_string();
        self.trace(&psid, "", direction, "pair_start", |_| {});
        let mut outbox: VecDeque<Envelope> = match engine.start() {
            Ok(s) => VecDeque::from(s.send),
            Err(e) => {
                self.fail_pairing_no_message(engine, peer_ip, "internal_error");
                return Err(e);
            }
        };
        let mut consented = false;
        loop {
            while let Some(e) = outbox.pop_front() {
                if e.kind == MessageType::SessionReady {
                    let now = Self::now_ms();
                    self.trace(&psid, "", direction, "ready_sent", |t| {
                        t.ready_sent_ms = Some(now)
                    });
                }
                if let Err(err) = session.send_envelope(&e).await {
                    // The socket died while we were flushing our own frame, so
                    // there is no incoming message to name.
                    self.fail_pairing_no_message(engine, peer_ip, "connection_lost");
                    return Err(err);
                }
            }
            let env = match tokio::time::timeout(
                Duration::from_millis(PAIRING_TIMEOUT_MS),
                session.next_envelope(),
            )
            .await
            {
                Err(_) => {
                    self.fail_pairing_no_message(engine, peer_ip, "timeout");
                    return Err(NetError::Timeout);
                }
                Ok(Err(e)) => {
                    self.fail_pairing_no_message(engine, peer_ip, "connection_lost");
                    return Err(e);
                }
                Ok(Ok(e)) => e,
            };
            if env.kind == MessageType::SessionReady {
                let now = Self::now_ms();
                self.trace(&psid, "", direction, "ready_recv", |t| {
                    t.ready_recv_ms = Some(now)
                });
            }

            let step = match engine.on_envelope(&env) {
                Ok(s) => s,
                Err(e) => {
                    self.fail_pairing(engine, peer_ip, env.kind, "invalid_transition");
                    let _ = session
                        .send_envelope(&auth_failure_envelope("pairing_failed"))
                        .await;
                    self.clear_pairing_for(engine);
                    return Err(e);
                }
            };
            if let Some(code) = &step.failed {
                let code = code.clone();
                self.fail_pairing(engine, peer_ip, env.kind, &code);
                let _ = session.send_envelope(&auth_failure_envelope(&code)).await;
                self.clear_pairing_for(engine);
                return Err(NetError::Denied(code));
            }
            if step.rejected {
                self.fail_pairing(engine, peer_ip, env.kind, "peer_rejected");
                self.clear_pairing_for(engine);
                return Err(NetError::Denied("peer rejected pairing".into()));
            }
            for e in step.send {
                outbox.push_back(e);
            }
            if let Some(outcome) = step.complete {
                // Flush the tail (session_ready) before handing the socket over.
                while let Some(e) = outbox.pop_front() {
                    if e.kind == MessageType::SessionReady {
                        let now = Self::now_ms();
                        self.trace(&psid, "", direction, "ready_sent", |t| {
                            t.ready_sent_ms = Some(now)
                        });
                    }
                    if let Err(err) = session.send_envelope(&e).await {
                        self.fail_pairing_no_message(engine, peer_ip, "connection_lost");
                        return Err(err);
                    }
                }
                self.trace_rekey(
                    &psid,
                    &outcome.session_id,
                    &outcome.peer.id,
                    direction,
                    "pair_done",
                );
                return Ok(outcome);
            }
            if step.awaiting_user {
                // Consent is asked of the local user exactly once, and only
                // once the peer's identity is known. A later `awaiting_user`
                // means the engine is waiting on the peer's message, not us, so
                // the loop simply keeps reading inbound.
                let Some(peer) = engine.peer_info().filter(|_| !consented) else {
                    continue;
                };
                consented = true;
                self.set_pairing_state(&peer, DeviceState::AwaitingApproval);
                self.emit(RuntimeEvent::PairingRequested { peer: peer.clone() });
                match self.await_consent(&peer).await {
                    Consent::Approve => {
                        self.set_pairing_state(&peer, DeviceState::Authenticating);
                        let s = match engine.user_approve() {
                            Ok(s) => s,
                            Err(e) => {
                                self.fail_pairing(engine, peer_ip, env.kind, "internal_error");
                                self.clear_pairing_for(engine);
                                return Err(e);
                            }
                        };
                        if let Some(code) = &s.failed {
                            let code = code.clone();
                            self.fail_pairing(engine, peer_ip, env.kind, &code);
                            let _ = session.send_envelope(&auth_failure_envelope(&code)).await;
                            self.clear_pairing_for(engine);
                            return Err(NetError::Denied(code));
                        }
                        for e in s.send {
                            outbox.push_back(e);
                        }
                    }
                    Consent::Timeout => {
                        return Err(self
                            .end_pairing_rejected(
                                session,
                                engine,
                                peer_ip,
                                env.kind,
                                "consent_timeout",
                                "approval timed out",
                            )
                            .await);
                    }
                    Consent::Reject(reason) => {
                        return Err(self
                            .end_pairing_rejected(
                                session,
                                engine,
                                peer_ip,
                                env.kind,
                                "rejected_locally",
                                &reason,
                            )
                            .await);
                    }
                }
            }
        }
    }

    /// End a pairing the local user refused or never answered: flush the
    /// rejection frame, publish why with a coarse code, drop the pending run.
    async fn end_pairing_rejected<S>(
        &self,
        session: &mut Session<S>,
        engine: &mut PairEngine,
        peer_ip: &str,
        incoming: MessageType,
        code: &str,
        reason: &str,
    ) -> NetError
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let err = match engine.user_reject(reason) {
            Ok(s) => {
                for e in s.send {
                    let _ = session.send_envelope(&e).await;
                }
                NetError::Denied(code.to_string())
            }
            Err(e) => e,
        };
        self.fail_pairing(engine, peer_ip, incoming, code);
        self.clear_pairing_for(engine);
        err
    }

    async fn await_consent(&self, peer: &PeerInfo) -> Consent {
        let (tx, mut rx) = mpsc::unbounded_channel::<Consent>();
        {
            let Ok(mut s) = self.shared.lock() else {
                return Consent::Reject("state poisoned".into());
            };
            s.pairing_approver = Some((peer.device_id.clone(), tx));
        }
        let decision =
            tokio::time::timeout(Duration::from_millis(PAIRING_TIMEOUT_MS), rx.recv()).await;
        if let Ok(mut s) = self.shared.lock() {
            s.pairing_approver = None;
        }
        match decision {
            Ok(Some(c)) => c,
            Ok(None) => Consent::Reject("pairing channel closed".into()),
            Err(_) => Consent::Timeout,
        }
    }
}

// ---------- helpers ----------

fn payload<T: serde::de::DeserializeOwned>(e: &Envelope) -> Result<T> {
    serde_json::from_value(e.payload.clone())
        .map_err(|_| NetError::State("malformed payload".into()))
}

/// Read exactly one framed message from the raw stream, returning its encoded
/// bytes and the decoded envelope so the caller can dispatch by type without
/// consuming the session that is built afterwards.
async fn read_first_frame<S>(stream: &mut S) -> Result<(Vec<u8>, Envelope)>
where
    S: AsyncRead + Unpin,
{
    let mut header = [0u8; 5];
    stream.read_exact(&mut header).await.map_err(NetError::Io)?;
    let len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
    let kind = FrameKind::from_u8(header[4])?;
    if len > kind.limit() {
        return Err(NetError::Proto(ProtoError::TooLarge {
            len,
            limit: kind.limit(),
        }));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        stream
            .read_exact(&mut payload)
            .await
            .map_err(NetError::Io)?;
    }
    let mut raw = header.to_vec();
    raw.extend_from_slice(&payload);
    if kind != FrameKind::Control {
        return Err(NetError::State("first frame must be control".into()));
    }
    let env = Envelope::from_frame(&Frame { kind, payload })?;
    Ok((raw, env))
}

/// A reader that replays a small pushback buffer before draining the inner
/// stream, so a frame read for dispatch can still be seen by `accept_session`.
struct PushStream<S> {
    pending: VecDeque<u8>,
    inner: S,
}

impl<S> PushStream<S> {
    fn new(pushed: Vec<u8>, inner: S) -> Self {
        Self {
            pending: VecDeque::from(pushed),
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PushStream<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.pending.is_empty() {
            let n = buf.remaining().min(self.pending.len());
            for _ in 0..n {
                let b = self.pending.pop_front().expect("non-empty");
                buf.put_slice(&[b]);
            }
            return Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PushStream<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, data)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Run a real Windows firewall diagnostic. Returns a note describing exactly
/// what to allow when inbound traffic is likely blocked, or `None` when the
/// firewall is off or already permits the port. Never requires admin rights.
fn firewall_diagnostic(port: u16) -> Option<String> {
    #[cfg(windows)]
    {
        let guidance = format!(
            "If peers cannot connect, allow inbound TCP {port} and UDP 5353 (mDNS) for UDB in \
             Windows Defender Firewall (requires admin): netsh advfirewall firewall add rule \
             name=\"UDB\" dir=in action=allow protocol=TCP localport={port}; and \
             netsh advfirewall firewall add rule name=\"UDB-mDNS\" dir=in action=allow \
             protocol=UDP localport=5353."
        );
        let Ok(show) = std::process::Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "show",
                "rule",
                "name=all",
                "dir=in",
            ])
            .output()
        else {
            return Some(guidance);
        };
        let text = String::from_utf8_lossy(&show.stdout).to_lowercase();
        let enabled = std::process::Command::new("netsh")
            .args(["advfirewall", "show", "allprofiles", "state"])
            .output()
            .ok()
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .to_lowercase()
                    .contains("on")
            })
            .unwrap_or(true);
        if !enabled {
            return None;
        }
        let covered = text.contains(&format!("localport={port}")) || text.contains("localport any");
        if covered {
            None
        } else {
            Some(guidance)
        }
    }
    #[cfg(not(windows))]
    {
        let _ = port;
        None
    }
}

/// One live session's transfer conversation, without the socket.
///
/// The serving task remains the only reader and the only writer of the socket;
/// this moves frames between it and a transfer. The outbound queue is bounded and
/// single, so a peer that stops reading slows the sender down instead of filling
/// this device's memory, the transfer's own frames keep their order, and a
/// session that dies makes every pending send fail.
pub struct SessionIo {
    endpoint: Arc<Endpoint>,
    device_id: String,
    frame_tx: mpsc::Sender<OutFrame>,
    reply_rx: Option<mpsc::Receiver<Inbound>>,
    /// True when this seam is the incoming half: it took the session's data
    /// routing as well as its reply queue, and must give both back.
    owns_incoming: bool,
}

impl Drop for SessionIo {
    fn drop(&mut self) {
        // Give the queues back so the next transfer on this session - in either
        // direction - can take them. If the session is gone there is nothing to
        // hand back to, and inbound chunks fall back to the M0 consumer's queue.
        if self.owns_incoming {
            if let Ok(mut s) = self.endpoint.shared.lock() {
                if let Some(sink) = s.data.get_mut(&self.device_id) {
                    sink.to_transfer = false;
                }
            }
        }
        let Some(rx) = self.reply_rx.take() else {
            return;
        };
        if let Ok(mut s) = self.endpoint.shared.lock() {
            if s.sessions.get(&self.device_id).is_some() {
                s.pending_reply_rx.insert(self.device_id.clone(), rx);
            }
        }
    }
}

impl SessionIo {
    /// Refuse an incoming offer: no acceptance means the sender is not allowed to
    /// put a single data frame on the wire, and this side has written nothing.
    pub async fn decline_offer(&mut self, stream_id: u64, reason: &str) -> Result<()> {
        let env = Envelope::new(
            MessageType::TransferAccept,
            format!("accept-{stream_id}"),
            0,
            serde_json::to_value(TransferAcceptPayload {
                stream_id,
                accepted: false,
                reason: Some(reason.to_string()),
                window_chunks: 0,
                // A refusal opens nothing: no epoch, and no bytes already held.
                resume_from: 0,
                generation: None,
            })
            .map_err(NetError::Json)?,
        );
        self.send_env(&env).await
    }
}

impl TransferIo for SessionIo {
    async fn send_env(&mut self, env: &Envelope) -> Result<()> {
        self.frame_tx
            .send(OutFrame::Control(env.clone()))
            .await
            .map_err(|_| NetError::Closed)
    }

    async fn send_chunk(&mut self, chunk: &Chunk) -> Result<()> {
        self.frame_tx
            .send(OutFrame::Data(chunk.clone()))
            .await
            .map_err(|_| NetError::Closed)
    }

    async fn recv_inbound(&mut self) -> Result<Inbound> {
        match self.reply_rx.as_mut() {
            Some(rx) => match rx.recv().await {
                Some(frame) => Ok(frame),
                None => Err(NetError::Closed),
            },
            None => Err(NetError::State("transfer io already consumed".into())),
        }
    }
}
