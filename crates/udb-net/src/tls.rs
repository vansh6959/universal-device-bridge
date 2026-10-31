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
