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
    /// Byte offset the sender claims the receiver already holds. Zero for a fresh
    /// transfer. This is a claim to check, never a position to write at: the
    /// receiver answers with its own proven `resume_from` in the acceptance.
    #[serde(default)]
    pub resume_from: u64,
    #[serde(default)]
    pub mime: Option<String>,
}

/// Either endpoint -> peer: this transfer should stop at the next chunk boundary.
///
/// The request names the epoch it applies to. A pause for an epoch this side has
/// already left is stale and is ignored, which is what makes a duplicate or late
/// pause command unable to stop a transfer that has moved on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferPausePayload {
    pub stream_id: u64,
    #[serde(default)]
    pub generation: u64,
}

/// The same shape answers in both directions of a pause, and the direction is
/// carried by the message type:
///
/// - `transfer_paused`, sender -> receiver: no further data chunk will be sent for
///   this epoch, and `offset` is how many file bytes were framed onto the session
///   in total. The receiver drains to exactly that number before it confirms, so
///   chunks that were already on the wire are accounted for rather than discarded.
/// - `transfer_pause_ok`, receiver -> sender: `offset` is how many bytes are
///   durably written on this device's disk. That number, not the sender's, is
///   where a resume starts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferPausedPayload {
    pub stream_id: u64,
    #[serde(default)]
    pub generation: u64,
    pub offset: u64,
}

/// Sender -> receiver: this paused transfer should continue, and the receiver
/// answers with a `transfer_accept` carrying the offset to resume from.
///
/// There is deliberately no offset here. A resume position is a fact about the
/// receiver's disk, so only the receiver may state one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferResumePayload {
    pub stream_id: u64,
    #[serde(default)]
    pub generation: u64,
}

/// Receiver -> sender, after `transfer_begin` and before any byte is written.
///
/// The receiver is the one that decides: a sender cannot make this device start
/// writing a file it has not agreed to, and `accepted = false` means no chunk is
/// ever put on the wire. The same envelope is the answer to a `transfer_resume`,
/// and there it also carries the proven `resume_from`.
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
    /// Bytes this side already holds for this transfer and has proved. Zero for a
    /// fresh transfer. The sender must seek here rather than to its own claim.
    #[serde(default)]
    pub resume_from: u64,
    /// The epoch this answer opens. Absent means a peer that predates M4, which
    /// cannot pause, so the transfer runs with M3's behaviour and no epoch filter.
    #[serde(default)]
    pub generation: Option<u64>,
}

/// Receiver -> sender: this many chunks have left the receiver's buffer, so the
/// sender may put that many more on the wire. Counted in chunks rather than bytes
/// because a hostile `chunk_size` in the announcement cannot then grow the
/// receiver's worst-case memory beyond `window_chunks * the chunk ceiling`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferCreditPayload {
    pub stream_id: u64,
    pub chunks: u64,
    /// The epoch the grant belongs to. A credit from before a pause cannot
    /// authorize data after the resume that followed it, so a sender applies a
    /// grant only when this matches the epoch it is sending under.
    #[serde(default)]
    pub generation: Option<u64>,
}

/// Either endpoint -> peer: stop this transfer, for the reason given.
///
/// A cancellation is never epoch-filtered: whatever state a transfer is in, being
/// told to stop must be believed, because the alternative is a peer that waits for
/// bytes that will never come.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferCancelPayload {
    pub stream_id: u64,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub generation: Option<u64>,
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

/// Either endpoint -> peer: this is what my clipboard holds now.
///
/// `rev` is a Lamport timestamp, not a sequence number: it is only comparable
/// against the receiver's own counter through the rule in `udb-net::clipboard`, and
/// it deliberately does not use wall-clock time, because a PC and a phone that
/// disagree about the time must not disagree about which copy won.
///
/// `sha256` and `bytes` describe `text` so a receiver can decide and can record an
/// audit line without the content ever leaving the process that verified it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardSetPayload {
    pub rev: u64,
    /// `"text"` in M6. Any other value is refused, so a later media milestone does
    /// not need a schema change.
    pub kind: String,
    pub text: String,
    pub sha256: String,
    pub bytes: u64,
    /// The sender's own marking that this is not safe to display or forward.
    #[serde(default)]
    pub sensitive: bool,
}

pub const NOTIFY_BODY_TEXT_MAX: usize = 4096;
pub const NOTIFY_RAW_ICON_MAX: usize = 24576;
pub const NOTIFY_BASE64_ICON_MAX: usize = 32768;
pub const NOTIFY_FRAME_MAX: usize = 65536;
pub const NOTIFY_ACTIONS_MAX: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationAction {
    pub id: String,
    pub title: String,
    #[serde(rename = "type")]
    pub action_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placeholder: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotifyPushPayload {
    pub id: String,
    pub key_hash: String,
    pub generation: u64,
    pub pkg: String,
    pub app_name: String,
    pub title: String,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_text: Option<String>,
    pub posted_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default)]
    pub is_clearable: bool,
    #[serde(default)]
    pub is_ongoing: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<NotificationAction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_png_b64: Option<String>,
}

impl NotifyPushPayload {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.id.is_empty() || self.id.len() > 64 {
            return Err("id must be 1..=64 characters");
        }
        if self.key_hash.len() != 16 || !self.key_hash.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("key_hash must be exactly 16 hex characters");
        }
        if self.pkg.is_empty() || self.pkg.len() > 128 {
            return Err("pkg must be 1..=128 characters");
        }
        if self.app_name.is_empty() || self.app_name.len() > 128 {
            return Err("app_name must be 1..=128 characters");
        }
        if self.title.len() > 256 {
            return Err("title must be <= 256 characters");
        }
        if self.text.len() > NOTIFY_BODY_TEXT_MAX {
            return Err("text must be <= 4096 bytes");
        }
        if let Some(sub) = &self.sub_text {
            if sub.len() > 128 {
                return Err("sub_text must be <= 128 characters");
            }
        }
        if let Some(cat) = &self.category {
            if cat.len() > 32 {
                return Err("category must be <= 32 characters");
            }
        }
        if self.actions.len() > NOTIFY_ACTIONS_MAX {
            return Err("actions must be <= 5");
        }
        for act in &self.actions {
            if act.id.is_empty() || act.id.len() > 64 {
                return Err("action id must be 1..=64 characters");
            }
            if act.title.is_empty() || act.title.len() > 64 {
                return Err("action title must be 1..=64 characters");
            }
            if act.action_type != "button" && act.action_type != "reply" {
                return Err("action type must be 'button' or 'reply'");
            }
            if let Some(p) = &act.placeholder {
                if p.len() > 128 {
                    return Err("placeholder must be <= 128 characters");
                }
            }
        }
        if let Some(icon) = &self.icon_png_b64 {
            if icon.len() > NOTIFY_BASE64_ICON_MAX {
                return Err("icon_png_b64 must be <= 32768 characters");
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotifyActionPayload {
    pub notification_id: String,
    pub key_hash: String,
    pub generation: u64,
    pub action_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_text: Option<String>,
    pub ts: u64,
}

impl NotifyActionPayload {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.notification_id.is_empty() || self.notification_id.len() > 64 {
            return Err("notification_id must be 1..=64 characters");
        }
        if self.key_hash.len() != 16 || !self.key_hash.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("key_hash must be exactly 16 hex characters");
        }
        match self.action_type.as_str() {
            "dismiss" => {}
            "action" => {
                let act_id = self.action_id.as_deref().unwrap_or("");
                if act_id.is_empty() || act_id.len() > 64 {
                    return Err("action_id required and must be 1..=64 characters");
                }
            }
            "reply" => {
                let act_id = self.action_id.as_deref().unwrap_or("");
                if act_id.is_empty() || act_id.len() > 64 {
                    return Err("action_id required and must be 1..=64 characters");
                }
                let reply = self.reply_text.as_deref().unwrap_or("");
                if reply.is_empty() || reply.len() > NOTIFY_BODY_TEXT_MAX {
                    return Err("reply_text required and must be 1..=4096 bytes");
                }
            }
            _ => return Err("invalid action_type; must be 'dismiss', 'reply', or 'action'"),
        }
        Ok(())
    }
}
