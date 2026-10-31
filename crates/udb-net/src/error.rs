use thiserror::Error;

#[derive(Debug, Error)]
pub enum NetError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("tls: {0}")]
    Tls(#[from] rustls::Error),
    #[error("protocol: {0}")]
    Proto(#[from] udb_proto::ProtoError),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("certificate generation failed")]
    Cert,
    #[error("peer certificate pin mismatch")]
    PinMismatch,
    #[error("transfer integrity failure")]
    Integrity,
    #[error("connection closed")]
    Closed,
}

pub type Result<T> = std::result::Result<T, NetError>;
