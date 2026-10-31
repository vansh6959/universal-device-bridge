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
