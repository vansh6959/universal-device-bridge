use crate::error::{NetError, Result};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::crypto::ring;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use std::sync::Arc;

/// SAN/CN used on the device leaf certificate.
pub const TLS_SERVER_NAME: &str = "udb.local";

/// A device's TLS material: a self-signed CA (the pairing pin / trust anchor)
/// and a leaf certificate signed by it that the device actually presents.
pub struct TlsIdentity {
    pub ca_der: Vec<u8>,
    pub leaf_der: Vec<u8>,
    pub leaf_key_pkcs8: Vec<u8>,
}

impl TlsIdentity {
    /// Generate a fresh CA + leaf. In production the CA is created once per
    /// device and its certificate is the value exchanged during QR pairing.
    pub fn generate() -> Result<Self> {
        let ca_kp = rcgen::KeyPair::generate().map_err(|_| NetError::Cert)?;
        let mut ca_params =
            rcgen::CertificateParams::new(vec![TLS_SERVER_NAME.to_string()])
                .map_err(|_| NetError::Cert)?;
        ca_params.distinguished_name.push(rcgen::DnType::CommonName, "UDB Device CA");
        ca_params.not_before = rcgen::date_time_ymd(2024, 1, 1);
        ca_params.not_after = rcgen::date_time_ymd(2034, 1, 1);
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_kp).map_err(|_| NetError::Cert)?;

        let leaf_kp = rcgen::KeyPair::generate().map_err(|_| NetError::Cert)?;
        let mut leaf_params =
            rcgen::CertificateParams::new(vec![TLS_SERVER_NAME.to_string()])
                .map_err(|_| NetError::Cert)?;
        leaf_params.distinguished_name.push(rcgen::DnType::CommonName, TLS_SERVER_NAME);
        leaf_params.not_before = rcgen::date_time_ymd(2024, 1, 1);
        leaf_params.not_after = rcgen::date_time_ymd(2034, 1, 1);
        let leaf = leaf_params
            .signed_by(&leaf_kp, &ca, &ca_kp)
            .map_err(|_| NetError::Cert)?;

        Ok(Self {
            ca_der: ca.der().to_vec(),
            leaf_der: leaf.der().to_vec(),
            leaf_key_pkcs8: leaf_kp.serialized_der().to_vec(),
        })
    }
}

pub fn server_config(identity: &TlsIdentity) -> Result<Arc<ServerConfig>> {
    let certs = vec![
        CertificateDer::from(identity.leaf_der.clone()),
        CertificateDer::from(identity.ca_der.clone()),
    ];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.leaf_key_pkcs8.clone()));
    let provider = Arc::new(ring::default_provider());
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(Arc::new(cfg))
}

/// Client config that trusts ONLY the given CA certificates (the pairing pins).
/// Any device not paired fails the TLS handshake.
pub fn client_config(pinned_ca_certs: &[Vec<u8>]) -> Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    for der in pinned_ca_certs {
        roots.add(CertificateDer::from(der.clone()))?;
    }
    let provider = Arc::new(ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

pub fn server_name() -> ServerName<'static> {
    ServerName::try_from(TLS_SERVER_NAME).expect("valid name")
}

/// Certificates a peer presented during a handshake, captured for pairing.
#[derive(Clone, Debug, Default)]
pub struct PeerCertCapture(std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>);

impl PeerCertCapture {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn captured(&self) -> Vec<Vec<u8>> {
        self.0.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// SHA-256 of the leaf (first) certificate the peer presented.
    pub fn leaf_sha256(&self) -> Option<String> {
        use sha2::Digest;
        self.captured()
            .first()
            .map(|der| hex::encode(sha2::Sha256::digest(der)))
    }
}

/// TLS verifier used **only** for the pairing handshake.
///
/// During pairing the peer's CA is by definition not yet a trust anchor, so the
/// certificate cannot be validated the usual way. That is safe here and only
/// here, because the handshake transcript is exported and folded into the
/// SPAKE2+ context: a substitute certificate changes the exporter, which
/// changes the transcript, which makes key confirmation fail. Everything after
/// pairing uses [`client_config`] with the stored pin and full validation.
///
/// Using this verifier for a normal session would defeat the trust model.
#[derive(Debug)]
struct PairingVerifier {
    capture: PeerCertCapture,
}

impl rustls::client::danger::ServerCertVerifier for PairingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let mut chain = vec![end_entity.as_ref().to_vec()];
        chain.extend(intermediates.iter().map(|c| c.as_ref().to_vec()));
        if let Ok(mut guard) = self.capture.0.lock() {
            *guard = chain;
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        // Accept the schemes our own leaf uses; the signature is not trusted
        // here, only recorded.
        vec![
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
        ]
    }
}

/// Client config for the pairing handshake only. See [`PairingVerifier`].
pub fn pairing_client_config(capture: PeerCertCapture) -> Result<Arc<ClientConfig>> {
    let provider = Arc::new(ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PairingVerifier { capture }))
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Channel binding material for a client side of a pairing handshake: the
/// RFC 5705 exporter output for this exact connection, keyed by the pairing
/// session id. Both peers derive the same bytes.
pub fn channel_binding_client(
    conn: &rustls::ClientConnection,
    label: &str,
    sid: &str,
    len: usize,
) -> Result<Vec<u8>> {
    let mut out = vec![0u8; len];
    conn.export_keying_material(&mut out[..], label.as_bytes(), Some(sid.as_bytes()))?;
    Ok(out)
}

/// [`channel_binding_client`] for the side that accepted the connection.
pub fn channel_binding_server(
    conn: &rustls::ServerConnection,
    label: &str,
    sid: &str,
    len: usize,
) -> Result<Vec<u8>> {
    let mut out = vec![0u8; len];
    conn.export_keying_material(&mut out[..], label.as_bytes(), Some(sid.as_bytes()))?;
    Ok(out)
}

/// The leaf certificate the peer presented on this client connection.
pub fn peer_leaf(conn: &rustls::ClientConnection) -> Option<Vec<u8>> {
    conn.peer_certificates()
        .and_then(|chain| chain.first())
        .map(|der| der.as_ref().to_vec())
}
