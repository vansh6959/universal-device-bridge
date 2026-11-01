use pakery_spake2plus::Spake2PlusError;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, PairError>;

#[derive(Debug, Error)]
pub enum PairError {
    /// Key confirmation failed: the peer did not prove knowledge of the QR
    /// secret over this transcript. The single outcome an attacker must see.
    #[error("pairing authentication failed")]
    AuthFailed,
    /// A protocol share was not a valid group element.
    #[error("pairing share rejected")]
    BadShare,
    #[error("crypto error: {0}")]
    Crypto(String),
}

impl From<Spake2PlusError> for PairError {
    fn from(e: Spake2PlusError) -> Self {
        match e {
            Spake2PlusError::ConfirmationFailed => PairError::AuthFailed,
            Spake2PlusError::InvalidPoint | Spake2PlusError::IdentityPoint => PairError::BadShare,
            Spake2PlusError::InternalError(msg) => PairError::Crypto(msg.to_string()),
        }
    }
}

impl PairError {
    /// True when the peer failed to prove knowledge of the secret over this
    /// transcript, as opposed to sending something unparseable.
    pub fn is_auth_failure(&self) -> bool {
        matches!(self, PairError::AuthFailed)
    }

    /// The coarse code put on the wire. Deliberately identical for every
    /// failure so a remote peer cannot learn which cryptographic check tripped.
    pub fn wire_code(&self) -> &'static str {
        "auth_failure"
    }
}
