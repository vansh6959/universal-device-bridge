//! UDB networking: authenticated transport, framing session, resumable file
//! transfer and LAN discovery.

pub mod discovery;
pub mod error;
pub mod session;
pub mod tls;
pub mod transfer;

pub use discovery::{Discovery, SERVICE_TYPE};
pub use error::{NetError, Result};
pub use session::Session;
pub use tls::{client_config, server_config, server_name, TlsIdentity, TLS_SERVER_NAME};
pub use transfer::{receive_file, send_file, sha256_hex, Received, DEFAULT_CHUNK_SIZE};

pub use tokio_rustls;
