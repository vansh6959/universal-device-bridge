//! Cross-implementation TLS exporter parity server.
//!
//! Started by `apps/android/.../RustlsExporterParityTest`, which connects to it
//! with Conscrypt (the TLS stack Android ships) and compares RFC 5705 exporter
//! bytes derived from the *same* session on both ends.
//!
//! Prints machine-readable lines on stdout and flushes each one:
//!   LISTEN <port>          the port it bound
//!   SESSION <protocol>     the negotiated version, e.g. TLSv1.3
//!   SERVER_CB <hex>        exporter output from the production helper
//!   DONE
//!
//! Build with `cargo build -p udb-net --example exporter_server`.

use std::io::Write;

use tokio_rustls::TlsAcceptor;
use udb_net::{
    channel_binding_server, server_config, EXPORTER_LABEL, SESSION_CB_CONTEXT, TlsIdentity,
};

/// The context both sides must use. Kept identical to the client test.
const CONTEXT: &str = SESSION_CB_CONTEXT;

#[tokio::main]
async fn main() {
    let port: u16 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let identity = TlsIdentity::generate().expect("tls identity");
    let cfg = server_config(&identity).expect("server config");
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("bind");
    let bound = listener.local_addr().expect("local addr");
    println!("LISTEN {}", bound.port());
    println!("LABEL {EXPORTER_LABEL}");
    println!("CONTEXT {CONTEXT}");
    std::io::stdout().flush().unwrap();

    let acceptor = TlsAcceptor::from(cfg);
    let Ok((tcp, _peer)) = listener.accept().await else {
        println!("ERROR accept failed");
        return;
    };
    let stream = match acceptor.accept(tcp).await {
        Ok(s) => s,
        Err(e) => {
            println!("ERROR handshake {e}");
            std::io::stdout().flush().unwrap();
            return;
        }
    };
    let conn = stream.get_ref().1;
    let version = conn
        .protocol_version()
        .map(|v| format!("{v:?}"))
        .unwrap_or_else(|| "unknown".into());
    let cb = channel_binding_server(conn, EXPORTER_LABEL, CONTEXT, 32).expect("exporter");
    println!("SESSION {version}");
    println!("SERVER_CB {}", hex::encode(cb));
    std::io::stdout().flush().unwrap();
    println!("DONE");
    std::io::stdout().flush().unwrap();
}
