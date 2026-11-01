//! UDB identity, pairing state and local persistence.

pub mod error;
pub mod identity;
pub mod pairing;
pub mod store;

pub use error::CoreError;
pub use identity::{DeviceId, Identity, KeyPair};
pub use pairing::{
    PairingRegistry, PairingSecret, PairingSession, PAIRING_DEFAULT_TTL_SECS,
    PAIRING_SECRET_BYTES,
};
pub use store::{DeviceRecord, PairingAudit, Store, TransferRecord, TrustStatus};
