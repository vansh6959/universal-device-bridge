//! UDB pairing cipher: SPAKE2+ (RFC 9383) with the UDB ciphersuite and role
//! binding.
//!
//! Roles follow RFC 9383 exactly:
//! - the device that **showed** the QR code holds the password and is the
//!   *Verifier* (it stores only the verifier record `(w0, L)`, never the
//!   password);
//! - the device that **scanned** it is the *Prover* (a.k.a. claimant).
//!
//! The `context` passed to SPAKE2+ is the UDB pairing transcript, which already
//! folds in every framed byte exchanged, both TLS certificate chains and the
//! session id; `id_prover`/`id_verifier` are the two Ed25519 identity public
//! keys. So a successful SPAKE2+ run proves, in one step, that the peer knows
//! the QR secret, that it is the device whose identity it claims, and that it is
//! on the TLS channel we are looking at.

mod error;

pub use error::{PairError, Result};

use hkdf::Hkdf;
use pakery_core::crypto::CpaceGroup;
use pakery_core::SharedSecret;
use pakery_crypto::{
    HkdfSha256, HmacSha256, P256Group, Sha256Hash, SPAKE2_P256_M_COMPRESSED,
    SPAKE2_P256_N_COMPRESSED,
};
use pakery_spake2plus::{Prover, ProverState, Spake2PlusCiphersuite, Verifier, VerifierState};
use rand_core::CryptoRng;
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

/// Named in the pairing transcript so a peer can prove which suite it ran.
pub const SUITE_NAME: &str = "SPAKE2+-P256-SHA256-HKDF-SHA256-HMAC-SHA256";

/// The RFC 9383 P-256 + SHA-256 suite. `Nh` for the password is SHA-512, which
/// yields 64 wide bytes that reduce to a uniform scalar.
pub struct Spake2PlusP256Sha256;

impl Spake2PlusCiphersuite for Spake2PlusP256Sha256 {
    type Group = P256Group;
    type Hash = Sha256Hash;
    type Kdf = HkdfSha256;
    type Mac = HmacSha256;

    const NH: usize = 32;
    const M_BYTES: &'static [u8] = &SPAKE2_P256_M_COMPRESSED;
    const N_BYTES: &'static [u8] = &SPAKE2_P256_N_COMPRESSED;
}

type Suite = Spake2PlusP256Sha256;
type Scalar = <P256Group as CpaceGroup>::Scalar;

/// Domain separation for the password-to-scalar derivation, so these scalars
/// cannot collide with any other use of the same secret.
const SCALAR_DOMAIN: &[u8] = b"UDB/SPAKE2+/v1/";

fn sys_rng() -> impl CryptoRng {
    rand_core::UnwrapErr(getrandom::SysRng)
}

/// `HashToScalar` for one of the two password scalars.
fn hash_to_scalar(password: &[u8], label: &[u8]) -> Result<Scalar> {
    let mut h = Sha512::new();
    h.update(SCALAR_DOMAIN);
    h.update(label);
    h.update((password.len() as u32).to_be_bytes());
    h.update(password);
    let wide = h.finalize();
    P256Group::scalar_from_wide_bytes(&wide[..])
        .map_err(|e| PairError::Crypto(e.to_string()))
}

/// The ephemeral verifier record built from the QR secret. It is held in
/// memory for the duration of one pairing run and dropped after; the password
/// itself is never stored.
pub struct VerifierRecord {
    w0: Scalar,
    l: Vec<u8>,
}

impl VerifierRecord {
    pub fn from_password(password: &[u8]) -> Result<Self> {
        let w0 = hash_to_scalar(password, b"w0")?;
        let w1 = hash_to_scalar(password, b"w1")?;
        Ok(Self {
            w0,
            l: pakery_spake2plus::compute_verifier::<Suite>(&w1),
        })
    }

    /// `L = w1*G`, the point the verifier would persist in a long-lived
    /// deployment. Sent to nothing; used only inside this run.
    pub fn verifier_point(&self) -> &[u8] {
        &self.l
    }
}

/// Outcome of a completed, mutually confirmed pairing run.
pub struct PairedKeys {
    k_shared: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for PairedKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PairedKeys(<redacted {} bytes>)", self.k_shared.len())
    }
}

impl PairedKeys {
    fn from_shared(secret: SharedSecret) -> Self {
        Self {
            k_shared: Zeroizing::new(secret.as_bytes().to_vec()),
        }
    }

    pub fn k_shared(&self) -> &[u8] {
        &self.k_shared
    }

    /// Domain-separated expansion of `K_shared` into application key material.
    pub fn derive(&self, label: &str, len: usize) -> Zeroizing<Vec<u8>> {
        let hk = Hkdf::<sha2::Sha256>::new(None, &self.k_shared);
        let mut out = vec![0u8; len];
        hk.expand(label.as_bytes(), &mut out)
            .expect("HKDF-Expand cannot fail for a 32-byte IKM and short output");
        Zeroizing::new(out)
    }

    /// A public, non-reversible label for an audit row: proves a pairing
    /// finished without disclosing anything about the key.
    pub fn audit_fingerprint(&self) -> String {
        hex::encode(&self.derive("UDB/AUDIT/v1", 8)[..])
    }

    /// `SHA-256(context || K_shared)` — the value each side's identity-binding
    /// signature is built from. Lives here rather than in each caller so the
    /// Windows and Android paths cannot drift apart.
    pub fn consent_hash(&self, context: &[u8]) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(context);
        h.update(self.k_shared());
        h.finalize().into()
    }
}

/// The claimant (QR scanner) side of the run.
pub struct Claimant {
    state: ProverState<Suite>,
    share_p: Vec<u8>,
}

/// What the claimant returns after confirming the verifier: the shared keys
/// plus `confirmP`, which must be sent to the verifier to complete the run.
#[derive(Debug)]
pub struct ClaimantDone {
    pub keys: PairedKeys,
    pub confirm_p: Vec<u8>,
}

impl Claimant {
    /// Produce message 1 (`shareP`) to send to the verifier.
    pub fn start(
        password: &[u8],
        context: &[u8],
        id_claimant: &[u8],
        id_verifier: &[u8],
    ) -> Result<Self> {
        let w0 = hash_to_scalar(password, b"w0")?;
        let w1 = hash_to_scalar(password, b"w1")?;
        let (share_p, state) = Prover::<Suite>::start(
            &w0,
            &w1,
            context,
            id_claimant,
            id_verifier,
            &mut sys_rng(),
        )
        .map_err(PairError::from)?;
        Ok(Self { state, share_p })
    }

    pub fn share(&self) -> &[u8] {
        &self.share_p
    }

    /// Consume `shareV` + `confirmV`. Fails if the peer did not prove knowledge
    /// of the same secret over the same transcript and identities.
    pub fn finish(self, share_v: &[u8], confirm_v: &[u8]) -> Result<ClaimantDone> {
        let output = self
            .state
            .finish(share_v, confirm_v)
            .map_err(PairError::from)?;
        let confirm_p = output.confirm_p.clone();
        let keys = PairedKeys::from_shared(output.into_session_key());
        Ok(ClaimantDone { keys, confirm_p })
    }
}

/// The verifier (QR show) side of the run.
pub struct VerifierRun {
    state: VerifierState,
    share_v: Vec<u8>,
    confirm_v: Vec<u8>,
}

impl VerifierRun {
    pub fn start(
        record: &VerifierRecord,
        share_p: &[u8],
        context: &[u8],
        id_claimant: &[u8],
        id_verifier: &[u8],
    ) -> Result<Self> {
        // RFC order: the prover's identity is `id_prover`, ours is `id_verifier`.
        let (share_v, confirm_v, state) = Verifier::<Suite>::start(
            share_p,
            &record.w0,
            &record.l,
            context,
            id_claimant,
            id_verifier,
            &mut sys_rng(),
        )
        .map_err(PairError::from)?;
        Ok(Self {
            state,
            share_v,
            confirm_v,
        })
    }

    pub fn share(&self) -> &[u8] {
        &self.share_v
    }

    pub fn confirm(&self) -> &[u8] {
        &self.confirm_v
    }

    pub fn finish(self, confirm_p: &[u8]) -> Result<PairedKeys> {
        let output = self.state.finish(confirm_p).map_err(PairError::from)?;
        Ok(PairedKeys::from_shared(output.into_session_key()))
    }
}
