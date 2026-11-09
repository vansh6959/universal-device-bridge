//! UDB wire protocol: framing, envelopes and message payloads.
//!
//! This crate is the Rust mirror of `protocol/` and is the source of truth for
//! the desktop. Android mirrors the same framing and JSON schema in Kotlin.

pub mod chunk;
pub mod envelope;
pub mod error;
pub mod frame;
pub mod messages;
pub mod pairing;

pub use chunk::Chunk;
pub use envelope::{all_message_types, Envelope, MessageType, PROTOCOL_VERSION};
pub use error::ProtoError;
pub use frame::{Frame, FrameDecoder, FrameKind, MAX_CONTROL_FRAME, MAX_DATA_FRAME};
pub use messages::{
    ClipboardSetPayload, NotificationAction, NotifyActionPayload, NotifyPushPayload,
    NOTIFY_ACTIONS_MAX, NOTIFY_BASE64_ICON_MAX, NOTIFY_BODY_TEXT_MAX, NOTIFY_FRAME_MAX,
    NOTIFY_RAW_ICON_MAX,
};
pub use pairing::{binding_blob, PairRole, Transcript, ID_BIND_DOMAIN, PAIR_DOMAIN};
