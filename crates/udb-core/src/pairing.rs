//! Ephemeral pairing material: the one-time QR secret, its session, and the
//! rate limiter that guards it.
//!
//! Nothing here is ever persisted. The pairing secret lives in memory, is
//! wiped on drop, and is redacted from every `Debug` output so it cannot reach
//! a log.

use crate::error::{CoreError, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::{RngCore, rngs::OsRng};
use std::collections::HashMap;
use zeroize::Zeroizing;

/// 256-bit secret, generated from the OS CSPRNG.
pub const PAIRING_SECRET_BYTES: usize = 32;
/// A pairing offer is only valid for two minutes.
pub const PAIRING_DEFAULT_TTL_SECS: u64 = 120;
/// Failed pairing attempts allowed per source address inside the window.
pub const RATE_LIMIT_MAX_ATTEMPTS: usize = 5;
pub const RATE_LIMIT_WINDOW_SECS: u64 = 60;

const SECRET_DOMAIN: &[u8] = b"UDB/PAIR-SECRET/v1";

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    OsRng.fill_bytes(&mut out);
    out
}

fn random_b64<const N: usize>() -> String {
    URL_SAFE_NO_PAD.encode(random_bytes::<N>())
}

/// The high-entropy bootstrap secret carried by the QR code.
pub struct PairingSecret(Zeroizing<[u8; PAIRING_SECRET_BYTES]>);

impl std::fmt::Debug for PairingSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the secret; only a non-reversible label for debugging.
        write!(f, "PairingSecret(<redacted {} bytes>)", PAIRING_SECRET_BYTES)
    }
}

impl PairingSecret {
    pub fn generate() -> Self {
        Self(Zeroizing::new(random_bytes::<PAIRING_SECRET_BYTES>()))
    }

    pub fn from_bytes(bytes: [u8; PAIRING_SECRET_BYTES]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn from_base64(s: &str) -> Result<Self> {
        let raw = URL_SAFE_NO_PAD
            .decode(s)
            .map_err(|e| CoreError::Crypto(format!("bad pairing secret: {e}")))?;
        if raw.len() != PAIRING_SECRET_BYTES {
            return Err(CoreError::Crypto("pairing secret wrong length".into()));
        }
        let mut buf = [0u8; PAIRING_SECRET_BYTES];
        buf.copy_from_slice(&raw);
        Ok(Self::from_bytes(buf))
    }

    pub fn as_base64(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0.as_ref())
    }

    pub fn expose(&self) -> &[u8] {
        &self.0[..]
    }

    /// Domain-separated expansion of the QR secret into the password the
    /// SPAKE2+ run uses. Deliberately not the raw secret, so a leaked QR
    /// string and a leaked derived password can never be the same value in
    /// another context. Wiped when the caller drops it.
    pub fn spake2_password(&self) -> Zeroizing<Vec<u8>> {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(SECRET_DOMAIN);
        h.update(self.0.as_ref());
        Zeroizing::new(h.finalize().to_vec())
    }
}

/// A single, short-lived pairing offer created by the device that shows the QR.
/// Consuming it removes it from the registry, which is what makes it one-time.
#[derive(Debug)]
pub struct PairingSession {
    pub sid: String,
    pub secret: PairingSecret,
    pub created_at: u64,
    pub expires_at: u64,
}

impl PairingSession {
    pub fn new(now: u64, ttl_secs: u64) -> Self {
        Self {
            sid: random_b64::<16>(),
            secret: PairingSecret::generate(),
            created_at: now,
            expires_at: now.saturating_add(ttl_secs),
        }
    }

    pub fn is_live(&self, now: u64) -> bool {
        now < self.expires_at
    }
}

/// Server-side holder of the live pairing offer. In-memory by design: the
/// secret must not survive a restart, and an offer that outlives the screen
/// that displayed it is useless. Only one offer is live at a time, because only
/// one QR can be shown.
#[derive(Debug, Default)]
pub struct PairingRegistry {
    current: Option<PairingSession>,
    attempts: HashMap<String, AttemptWindow>,
}

#[derive(Debug)]
struct AttemptWindow {
    window_start: u64,
    failures: usize,
    blocked_until: u64,
}

impl PairingRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a fresh offer, discarding any earlier one.
    pub fn create(&mut self, now: u64, ttl_secs: u64) -> String {
        let s = PairingSession::new(now, ttl_secs);
        let sid = s.sid.clone();
        self.current = Some(s);
        sid
    }

    pub fn cancel(&mut self, sid: &str) {
        if self.current.as_ref().is_some_and(|s| s.sid == sid) {
            self.current = None;
        }
    }

    pub fn live_count(&self, now: u64) -> usize {
        usize::from(self.current.as_ref().is_some_and(|s| s.is_live(now)))
    }

    /// Consume the offer for a pairing attempt. Single use: it leaves the
    /// registry whether or not the run later succeeds, so a captured QR string
    /// cannot drive a second pairing.
    pub fn consume(&mut self, sid: &str, now: u64) -> Result<PairingSession> {
        let matched = self
            .current
            .as_ref()
            .is_some_and(|s| s.sid == sid && s.is_live(now));
        if !matched {
            let exists = self.current.as_ref().is_some_and(|s| s.sid == sid);
            return Err(if exists {
                CoreError::Crypto("pairing session expired".into())
            } else {
                CoreError::NotFound("pairing session".into())
            });
        }
        Ok(self.current.take().expect("checked above"))
    }

    /// Reject a source address that has failed too often, before spending any
    /// crypto on it.
    pub fn rate_limited(&self, key: &str, now: u64) -> bool {
        match self.attempts.get(key) {
            Some(w) => now < w.blocked_until,
            None => false,
        }
    }

    pub fn record_failure(&mut self, key: &str, now: u64) {
        let w = self.attempts.entry(key.to_string()).or_insert(AttemptWindow {
            window_start: now,
            failures: 0,
            blocked_until: 0,
        });
        if now.saturating_sub(w.window_start) > RATE_LIMIT_WINDOW_SECS {
            w.window_start = now;
            w.failures = 0;
        }
        w.failures += 1;
        if w.failures >= RATE_LIMIT_MAX_ATTEMPTS {
            w.blocked_until = now + RATE_LIMIT_WINDOW_SECS;
        }
    }

    pub fn record_success(&mut self, key: &str) {
        self.attempts.remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_debug_never_leaks_bytes() {
        let s = PairingSecret::generate();
        let rendered = format!("{s:?}");
        assert!(rendered.contains("redacted"));
        assert!(!rendered.contains(&hex::encode(s.expose())));
    }

    #[test]
    fn two_secrets_differ_and_derive_differently() {
        let a = PairingSecret::generate();
        let b = PairingSecret::generate();
        assert_ne!(a.expose(), b.expose());
        assert_ne!(a.spake2_password(), b.spake2_password());
        assert_ne!(&a.spake2_password()[..], a.expose());
    }

    #[test]
    fn secret_base64_roundtrips_and_rejects_bad_input() {
        let a = PairingSecret::generate();
        let b = PairingSecret::from_base64(&a.as_base64()).unwrap();
        assert_eq!(a.expose(), b.expose());
        assert!(PairingSecret::from_base64("not!!base64").is_err());
        assert!(PairingSecret::from_base64(&URL_SAFE_NO_PAD.encode([1u8; 31])).is_err());
    }

    #[test]
    fn registry_enforces_single_use_and_expiry() {
        let mut reg = PairingRegistry::new();
        let sid = reg.create(1_000, 120);
        assert!(reg.consume(&sid, 1_050).is_ok());
        assert!(
            matches!(reg.consume(&sid, 1_051), Err(CoreError::NotFound(_))),
            "a consumed offer must not be reusable"
        );

        let sid2 = reg.create(1_000, 120);
        assert!(matches!(reg.consume(&sid2, 1_120), Err(CoreError::Crypto(_))));
        assert!(!reg.rate_limited("1.2.3.4", 1_000));
    }

    #[test]
    fn creating_an_offer_replaces_the_previous_one() {
        let mut reg = PairingRegistry::new();
        let first = reg.create(1_000, 120);
        let second = reg.create(1_001, 120);
        assert_ne!(first, second);
        assert_eq!(reg.live_count(1_002), 1);
        assert!(reg.consume(&first, 1_002).is_err());
    }

    #[test]
    fn cancel_and_expiry_end_the_offer() {
        let mut reg = PairingRegistry::new();
        let sid = reg.create(1_000, 120);
        reg.cancel(&sid);
        assert_eq!(reg.live_count(1_001), 0);
        assert!(matches!(reg.consume(&sid, 1_001), Err(CoreError::NotFound(_))));

        let sid2 = reg.create(1_000, 5);
        assert_eq!(reg.live_count(1_006), 0);
        assert!(matches!(
            reg.consume(&sid2, 1_006),
            Err(CoreError::Crypto(_))
        ));
        assert_eq!(reg.live_count(1_004), 1);
    }

    #[test]
    fn rate_limit_blocks_after_the_threshold_then_expires() {
        let mut reg = PairingRegistry::new();
        let mut last = 0;
        for i in 0..RATE_LIMIT_MAX_ATTEMPTS {
            last = 100 + i as u64;
            assert!(!reg.rate_limited("peer", last));
            reg.record_failure("peer", last);
        }
        // The block is one full window from the failure that tripped it.
        let blocked_until = last + RATE_LIMIT_WINDOW_SECS;
        assert!(reg.rate_limited("peer", last));
        assert!(reg.rate_limited("peer", blocked_until - 1));
        assert!(!reg.rate_limited("peer", blocked_until));
        reg.record_failure("other", last);
        assert!(!reg.rate_limited("other", last), "limits are per source");
        reg.record_success("peer");
        assert!(!reg.rate_limited("peer", last));
    }

    #[test]
    fn failures_outside_the_window_do_not_accumulate() {
        let mut reg = PairingRegistry::new();
        for i in 0..(RATE_LIMIT_MAX_ATTEMPTS as u64) {
            reg.record_failure("peer", 100 + i * (RATE_LIMIT_WINDOW_SECS + 1));
        }
        assert!(
            !reg.rate_limited("peer", 100 + RATE_LIMIT_MAX_ATTEMPTS as u64 * (RATE_LIMIT_WINDOW_SECS + 1)),
            "spread-out failures must not trip the limiter"
        );
    }
}
