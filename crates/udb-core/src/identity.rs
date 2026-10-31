use crate::error::{CoreError, Result};
use ed25519_compact::{KeyPair as EdKeyPair, PublicKey, Seed, Signature};

/// Stable identifier: hex of the device Ed25519 public key.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DeviceId(pub String);

impl DeviceId {
    pub fn from_public_key(pk: &[u8]) -> Self {
        DeviceId(hex::encode(pk))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// An Ed25519 key pair used as the device's long-lived identity.
pub struct KeyPair {
    inner: EdKeyPair,
}

impl KeyPair {
    pub fn generate() -> Self {
        Self {
            inner: EdKeyPair::generate(),
        }
    }

    pub fn from_seed(seed: [u8; 32]) -> Result<Self> {
        EdKeyPair::try_from_seed(Seed::new(seed))
            .map(|inner| Self { inner })
            .map_err(|e| CoreError::Crypto(e.to_string()))
    }

    pub fn seed(&self) -> [u8; 32] {
        let s = self.inner.sk.seed();
        let mut out = [0u8; 32];
        out.copy_from_slice(s.as_ref());
        out
    }

    pub fn public_key(&self) -> Vec<u8> {
        self.inner.pk.as_ref().to_vec()
    }

    pub fn device_id(&self) -> DeviceId {
        DeviceId::from_public_key(&self.public_key())
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.inner.sk.sign(message, None).as_ref().to_vec()
    }

    /// Verify a signature against a raw 32-byte public key.
    pub fn verify(public_key: &[u8], signature: &[u8], message: &[u8]) -> Result<()> {
        let pk = PublicKey::from_slice(public_key).map_err(|e| CoreError::Crypto(e.to_string()))?;
        let sig = Signature::from_slice(signature).map_err(|e| CoreError::Crypto(e.to_string()))?;
        pk.verify(message, &sig)
            .map_err(|e| CoreError::Crypto(e.to_string()))
    }
}

/// A device identity: key pair plus human-facing metadata.
pub struct Identity {
    pub id: DeviceId,
    pub name: String,
    pub keypair: KeyPair,
}

impl Identity {
    pub fn generate(name: impl Into<String>) -> Self {
        let keypair = KeyPair::generate();
        let id = keypair.device_id();
        Self {
            id,
            name: name.into(),
            keypair,
        }
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.keypair.sign(message)
    }
}
