use thiserror::Error;

#[derive(Debug, Error)]
pub enum NetError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("tls: {0}")]
    Tls(#[from] rustls::Error),
    #[error("protocol: {0}")]
    Proto(#[from] udb_proto::ProtoError),
    #[error("pairing: {0}")]
    Pair(#[from] udb_pair::PairError),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("certificate generation failed")]
    Cert,
    #[error("peer certificate pin mismatch")]
    PinMismatch,
    #[error("invalid state: {0}")]
    State(String),
    /// A refusal this side enforces. Used by pairing *and* by session setup, so
    /// the wording must not claim pairing when there is none.
    #[error("denied: {0}")]
    Denied(String),
    #[error("timed out")]
    Timeout,
    #[error("transfer integrity failure")]
    Integrity,
    #[error("connection closed")]
    Closed,
}

pub type Result<T> = std::result::Result<T, NetError>;
