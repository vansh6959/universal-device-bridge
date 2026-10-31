//! UDB identity, pairing state and local persistence.

pub mod error;
pub mod identity;
pub mod store;

pub use error::CoreError;
pub use identity::{DeviceId, Identity, KeyPair};
pub use store::{DeviceRecord, Store, TransferRecord};
