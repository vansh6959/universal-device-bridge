use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("frame payload {len} bytes exceeds limit {limit}")]
    TooLarge { len: usize, limit: usize },
    #[error("unknown frame kind 0x{0:02x}")]
    UnknownKind(u8),
    #[error("insufficient buffer for frame header")]
    ShortHeader,
    #[error("malformed data chunk")]
    BadChunk,
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}
