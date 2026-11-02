use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    Windows,
    Android,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloPayload {
    pub device_id: String,
    pub name: String,
    pub platform: Platform,
    pub app_version: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
    /// Base64 random nonce used to derive the session id.
    pub nonce: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloOkPayload {
    pub session_id: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferBeginPayload {
    pub stream_id: u64,
    pub name: String,
    pub size: u64,
    pub chunk_size: u32,
    /// hex SHA-256 of the whole file.
    pub file_sha256: String,
    /// Byte offset the sender will resume from (0 for a fresh transfer).
    #[serde(default)]
    pub resume_from: u64,
    #[serde(default)]
    pub mime: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferResumePayload {
    pub stream_id: u64,
    /// Bytes already durably received by the receiver.
    pub received_bytes: u64,
}

/// Receiver -> sender, after `transfer_begin` and before any byte is written.
///
/// The receiver is the one that decides: a sender cannot make this device start
/// writing a file it has not agreed to, and `accepted = false` means no chunk is
/// ever put on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferAcceptPayload {
    pub stream_id: u64,
    pub accepted: bool,
    /// Why a refusal happened, for the sender's user. Never contains file content.
    #[serde(default)]
    pub reason: Option<String>,
    /// How many chunks the receiver is willing to hold un-consumed at once. A
    /// sender that sees a non-zero value stops at that many in flight and waits
    /// for `transfer_credit`. Zero means the peer does not do flow control, which
    /// is what an M1 or M2 receiver sends, and the sender then behaves as before.
    #[serde(default)]
    pub window_chunks: u64,
}

/// Receiver -> sender: this many chunks have left the receiver's buffer, so the
/// sender may put that many more on the wire. Counted in chunks rather than bytes
/// because a hostile `chunk_size` in the announcement cannot then grow the
/// receiver's worst-case memory beyond `window_chunks * the chunk ceiling`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferCreditPayload {
    pub stream_id: u64,
    pub chunks: u64,
}

/// Receiver -> sender, after hashing the bytes it actually received.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferResultPayload {
    pub stream_id: u64,
    pub verified: bool,
    /// The digest the sender declared.
    pub expected_sha256: String,
    /// The digest the receiver computed itself. Equal to the declared one only
    /// when `verified` is true.
    pub actual_sha256: String,
    /// Bytes the receiver actually wrote, not the size the sender claimed.
    pub received_bytes: u64,
    #[serde(default)]
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferCompletePayload {
    pub stream_id: u64,
    pub file_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AckPayload {
    pub ref_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorPayload {
    pub code: String,
    pub message: String,
}

/// Sent by the pairing initiator (the device that scanned the QR code).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairBeginPayload {
    pub sid: String,
    pub name: String,
    pub platform: Platform,
    pub min_version: u16,
    pub max_version: u16,
}

/// Sent by the pairing responder (the device that showed the QR code).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairBeginOkPayload {
    pub sid: String,
    pub name: String,
    pub platform: Platform,
    pub expires_at: u64,
    pub min_version: u16,
    pub max_version: u16,
    #[serde(default)]
    pub capabilities: Vec<String>,
}

/// SPAKE2+ message 1 (claimant -> verifier): the masked contribution X.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairChallengePayload {
    pub sid: String,
    pub x_b64: String,
}

/// SPAKE2+ message 2 (verifier -> claimant): the masked contribution Y plus the
/// verifier's key-confirmation tag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairResponsePayload {
    pub sid: String,
    pub y_b64: String,
    pub confirm_b64: String,
}

/// Key confirmation tag computed from the SPAKE2+ confirm key over the
/// full pairing transcript (see `pairing::Transcript`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairConfirmPayload {
    pub sid: String,
    pub confirm_b64: String,
}

/// Explicit local user consent, sent by each side once its user approved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairApprovePayload {
    pub sid: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairRejectPayload {
    pub sid: String,
    pub reason: String,
}

/// Long-lived identity material. The CA certificate carried here is the pin
/// that future sessions must present; it is not a secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityOfferPayload {
    pub device_id: String,
    /// base64 Ed25519 public key (32 bytes).
    pub identity_pubkey_b64: String,
    /// base64 DER of this device's self-signed CA = the TLS pin.
    pub ca_cert_b64: String,
    /// hex SHA-256 over `ca_cert` DER, for display and cross-checking.
    pub ca_cert_sha256: String,
    pub name: String,
    pub platform: Platform,
    pub protocol_version: u16,
    #[serde(default)]
    pub capabilities: Vec<String>,
}

/// Ed25519 proof that the peer owns the identity it claimed, bound to the
/// pairing transcript, the TLS channel and both identities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityAuthPayload {
    pub device_id: String,
    /// base64 of the 32-byte binding blob that was signed.
    pub binding_b64: String,
    /// base64 Ed25519 signature over `binding`.
    pub signature_b64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionOpenPayload {
    pub session_id: String,
    pub protocol_version: u16,
    #[serde(default)]
    pub capabilities: Vec<String>,
    pub heartbeat_interval_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionReadyPayload {
    pub session_id: String,
    pub heartbeat_interval_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisconnectPayload {
    pub reason: String,
}

/// Coarse authentication failure. Reasons are enum-like and must never carry
/// enough detail to tell an attacker which cryptographic check failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthFailurePayload {
    pub code: String,
}

/// LAN discovery metadata echoed by a peer on an established session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoverMetaPayload {
    pub device_id: String,
    pub name: String,
    pub platform: Platform,
    pub protocol_version: u16,
    #[serde(default)]
    pub capabilities: Vec<String>,
    pub port: u16,
}
