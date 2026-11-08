use crate::error::ProtoError;
use crate::frame::{encode, Frame, FrameKind};
use serde::{Deserialize, Serialize};

/// Wire protocol version carried in every envelope.
pub const PROTOCOL_VERSION: u16 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageType {
    Hello,
    HelloOk,
    Capabilities,
    DeviceInfo,
    PairStart,
    PairCommit,
    DiscoverMeta,
    PairBegin,
    PairChallenge,
    PairResponse,
    PairConfirm,
    PairApprove,
    PairReject,
    IdentityOffer,
    IdentityAuth,
    SessionOpen,
    SessionReady,
    Disconnect,
    AuthFailure,
    ClipboardSet,
    ClipboardGet,
    NotifyPush,
    NotifyAction,
    MediaCommand,
    MediaState,
    FsList,
    FsGet,
    TransferBegin,
    /// Receiver -> sender: the metadata was validated and bytes may start. A
    /// receiver sends this before it has written anything, which is what makes
    /// an unsolicited incoming file impossible.
    TransferAccept,
    TransferComplete,
    /// Receiver -> sender: this many more chunks may still be in flight. The
    /// receiver grants credit as it consumes bytes, so a sender never queues more
    /// than the receiver's bounded buffer can hold. Flow control by loss is not a
    /// design: a chunk that has no credit is simply not sent yet.
    TransferCredit,
    /// Receiver -> sender: the file's own SHA-256 and the verdict on it. Nothing
    /// counts as delivered until this says the digest matched.
    TransferResult,
    TransferResume,
    /// Either endpoint -> peer: stop scheduling data for this transfer at its next
    /// chunk boundary. A pause is a request, not a fact: it becomes a paused
    /// transfer only when the receiver confirms the offset it has written.
    TransferPause,
    /// Sender -> receiver: the pause boundary. No further chunk will be sent for
    /// this epoch, and the offset names how many bytes were sent in total, which
    /// is how far the receiver must drain before it may confirm.
    TransferPaused,
    /// Receiver -> sender: the pause is real, and this many bytes are on my disk.
    /// The next epoch starts from this offset.
    TransferPauseOk,
    TransferCancel,
    Ack,
    Error,
    Ping,
    Pong,
    #[serde(other)]
    Unknown,
}

/// The JSON control envelope shared by every message.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Envelope {
    pub v: u16,
    #[serde(rename = "type")]
    pub kind: MessageType,
    pub id: String,
    pub ts: u64,
    #[serde(default)]
    pub payload: serde_json::Value,
}

impl Envelope {
    pub fn new(kind: MessageType, id: impl Into<String>, ts: u64, payload: serde_json::Value) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            kind,
            id: id.into(),
            ts,
            payload,
        }
    }

    pub fn to_frame(&self) -> Result<Frame, ProtoError> {
        let json = serde_json::to_vec(self)?;
        Ok(Frame {
            kind: FrameKind::Control,
            payload: json,
        })
    }

    pub fn encode_bytes(&self) -> Result<Vec<u8>, ProtoError> {
        let frame = self.to_frame()?;
        encode(frame.kind, &frame.payload)
    }

    pub fn from_frame(frame: &Frame) -> Result<Self, ProtoError> {
        if frame.kind != FrameKind::Control {
            return Err(ProtoError::Json(serde_json::Error::io(
                std::io::Error::new(std::io::ErrorKind::InvalidData, "not a control frame"),
            )));
        }
        Ok(serde_json::from_slice(&frame.payload)?)
    }
}

/// Every type this implementation can put on the wire, so a test can compare the
/// enum against `protocol/schema/envelope.schema.json` instead of trusting a
/// hand-maintained list. `Unknown` is deliberately absent: it is what a receiver
/// decodes to, never something a sender emits.
pub fn all_message_types() -> Vec<MessageType> {
    use MessageType::*;
    vec![
        Hello, HelloOk, Capabilities, DeviceInfo, PairStart, PairCommit, DiscoverMeta, PairBegin,
        PairChallenge, PairResponse, PairConfirm, PairApprove, PairReject, IdentityOffer,
        IdentityAuth, SessionOpen, SessionReady, Disconnect, AuthFailure, ClipboardSet,
        ClipboardGet, NotifyPush, NotifyAction, MediaCommand, MediaState, FsList, FsGet,
        TransferBegin, TransferAccept, TransferComplete, TransferResult, TransferCredit,
        TransferResume, TransferPause, TransferPaused, TransferPauseOk, TransferCancel, Ack,
        Error, Ping, Pong,
    ]
}
