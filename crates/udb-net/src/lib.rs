//! UDB networking: authenticated transport, framing session, resumable file
//! transfer, LAN discovery and the QR/SPAKE2+ pairing state machine.

pub mod clipboard;
pub mod discovery;
pub mod endpoint;
pub mod error;
pub mod journal;
pub mod pair;
pub mod recovery;
pub mod restore;
pub mod runtime;
pub mod session;
pub mod tls;
pub mod transfer;

pub use journal::{Accepted, Journal};

pub use clipboard::{
    clip_log_line, ClipboardBridge, ClipboardState, HeldClip, RemoteDecision, CLIPBOARD_KIND_TEXT,
    CLIPBOARD_TEXT_MAX,
};
pub use discovery::{
    Discovery, DiscoveryEvent, DiscoveryRoster, ServiceRecord, SERVICE_TYPE, STALE_AFTER_SECS,
    TXT_CAPS, TXT_DEVICE_ID, TXT_NAME, TXT_PLATFORM, TXT_PORT, TXT_VERSION, parse_service,
    probe_reachable,
};
pub use endpoint::{
    detect_primary_ipv4, parse_qr, parse_qr_at, percent_decode, percent_encode, Endpoint, ParsedQr,
    QrOffer, OutFrame, SessionIo, CONTROL_QUEUE_DEPTH, DATA_QUEUE_DEPTH, MAX_ROUTED_CHUNK_BYTES, QR_PREFIX,
    QR_VERSION, SESSION_CB_CONTEXT,
};
pub use error::{NetError, Result};
pub use recovery::{reconcile_staged, StagedTransfer, StagedVerdict};
pub use pair::{
    auth_failure_envelope, commit_paired, disconnect_envelope, LocalMaterial, PairedOutcome,
    PeerInfo, PairEngine, Phase, Role, Step, EXPORTER_LABEL, MIN_SUPPORTED_VERSION,
};
pub use runtime::{
    accept_session, bind, coarse_auth_failure, open_session, session_binding, DeviceState,
    DeviceView, EventBus, Heartbeat, LocalNode, LiveSession, RuntimeEvent, SessionTable,
    CHANNEL_BINDING_LEN, DEFAULT_PORT, HEARTBEAT_INTERVAL_MS, HEARTBEAT_TIMEOUT_MS,
    PAIRING_TIMEOUT_MS,
};
pub use session::{Inbound, Session};
pub use tls::{
    channel_binding_client, channel_binding_server, client_config, pairing_client_config,
    peer_leaf, server_config, server_name, PeerCertCapture, TlsIdentity, TLS_SERVER_NAME,
};
pub use transfer::{
    hash_file, receive_announced_file, receive_announced_file_with, receive_file,
    sanitize_transfer_name, send_file, send_transfer, sha256_hex, staged_path, unique_path,
    CREDIT_GRANT_CHUNKS, CHECKPOINT_BYTES,
    CheckpointCommit, CheckpointProposal, CompletionProof, DEFAULT_CHUNK_SIZE,
    DEFAULT_ACCEPT_TIMEOUT,
    DEFAULT_IDLE_TIMEOUT, DEFAULT_PAUSE_HOLD, DEFAULT_PAUSE_WAIT, DEFAULT_RESULT_TIMEOUT,
    DurableCheckpoints, DurabilityEvent, DurabilityObserver, MAX_RECEIVE_BYTES, ParkedReceive,
    ReceiveOptions, TRANSFER_WINDOW_CHUNKS, Received, TransferControl, TransferIntent, TransferIo,
    TransferProgress, TransferReport, TransferRequest, TransferStage, TransferStatus,
};

pub use tokio_rustls;
