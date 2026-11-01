//! DPAPI-backed storage for the UDB desktop's long-lived identity seed.
//!
//! Before this crate the seed sat in `identity.json` as plaintext hex in the app
//! data directory: anyone who could read the profile could impersonate the
//! device forever, and the paired peers had no way to tell.
//!
//! The seed is now wrapped with Windows Data Protection API
//! (`CryptProtectData`) at **user scope**, with application-specific entropy,
//! and written as an opaque blob. What that protects against, and what it does
//! not, is spelled out in SECURITY.md; the short version is that it defends the
//! key at rest against other accounts and casual file access, and cannot defend
//! it against code already running as this user.
//!
//! There is deliberately no plaintext fallback. If protection or unprotection
//! fails, callers get an error; generating a fresh identity instead would
//! silently break every pairing, which is worse than a visible failure.

use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum SecretStoreError {
    /// DPAPI refused the call. Carries no secret material.
    #[error("secret storage failed: {0}")]
    Protected(String),
    /// The stored blob is absent.
    #[error("no stored secret")]
    Missing,
    /// The blob exists but cannot be unwrapped (wrong user, wrong entropy, or
    /// tampered data). Never retried silently.
    #[error("stored secret could not be unlocked")]
    Unlocked,
    #[error("secret storage is not supported on this platform")]
    Unsupported,
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, SecretStoreError>;

/// Application-specific entropy mixed into DPAPI. It is not a password and is
/// not secret; it binds the blob to this app so another DPAPI user in the same
/// profile cannot simply hand our blob to its own `CryptUnprotectData` call and
/// get the seed out without also knowing this value.
///
/// Mixed with a per-install random component kept alongside the blob, which is
/// what actually stops a same-app caller from unwrapping a blob copied from a
/// different machine or user.
pub const APP_ENTROPY: &[u8] = b"UDB/identity-seed/v1";

/// Length of the per-install random entropy suffix.
const LOCAL_ENTROPY_LEN: usize = 16;

/// Combine the fixed app label with the per-install suffix.
fn full_entropy(local_suffix: &[u8]) -> Vec<u8> {
    let mut e = Vec::with_capacity(APP_ENTROPY.len() + local_suffix.len());
    e.extend_from_slice(APP_ENTROPY);
    e.extend_from_slice(local_suffix);
    e
}

fn random_suffix() -> Vec<u8> {
    use rand::RngCore;
    let mut b = [0u8; LOCAL_ENTROPY_LEN];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b.to_vec()
}

/// A protected secret living at a path. The path holds ciphertext plus the
/// public per-install entropy suffix; neither is the secret.
pub struct ProtectedSecret {
    path: std::path::PathBuf,
    suffix_path: std::path::PathBuf,
}

impl ProtectedSecret {
    pub fn new(path: impl Into<std::path::PathBuf>) -> Self {
        let path = path.into();
        let mut suffix_path = path.clone();
        suffix_path.set_extension("ent");
        Self { path, suffix_path }
    }

    pub fn exists(&self) -> bool {
        self.path.exists() && self.suffix_path.exists()
    }

    fn suffix(&self) -> Result<Vec<u8>> {
        std::fs::read(&self.suffix_path).map_err(|_| SecretStoreError::Missing)
    }

    /// Write `data`, creating the per-install entropy on first use.
    pub fn store(&self, data: &[u8]) -> Result<()> {
        if !self.suffix_path.exists() {
            if let Some(parent) = self.suffix_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&self.suffix_path, random_suffix())?;
        }
        let suffix = self.suffix()?;
        let blob = protect(&full_entropy(&suffix), data)?;
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // Write the ciphertext only; the caller's plaintext copy is zeroized on
        // drop, and nothing here logs it.
        std::fs::write(&self.path, blob)?;
        Ok(())
    }

    pub fn load(&self) -> Result<Zeroizing<Vec<u8>>> {
        if !self.exists() {
            return Err(SecretStoreError::Missing);
        }
        let suffix = self.suffix()?;
        let blob = std::fs::read(&self.path)?;
        Ok(Zeroizing::new(unprotect(
            &full_entropy(&suffix),
            &blob,
        )?))
    }

    /// Adopt an existing plaintext file into protected storage and remove it.
    ///
    /// Returns `Ok(None)` when there is nothing to migrate. A failure to delete
    /// the legacy file is reported, because leaving a plaintext copy behind is
    /// the exact condition this exists to fix; the caller must not ignore it.
    pub fn migrate_plaintext(&self, legacy: &std::path::Path) -> Result<Option<Zeroizing<Vec<u8>>>> {
        if !legacy.exists() {
            return Ok(None);
        }
        let raw = std::fs::read(legacy)?;
        let secret = Zeroizing::new(raw);
        self.store(&secret)?;
        std::fs::remove_file(legacy)?;
        Ok(Some(secret))
    }
}

#[cfg(windows)]
mod imp {
    use super::{Result, SecretStoreError};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPT_INTEGER_BLOB,
    };

    fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
        CRYPT_INTEGER_BLOB {
            cbData: data.len() as u32,
            pbData: data.as_ptr() as *mut u8,
        }
    }

    /// `CRYPTPROTECT_UI_FORBIDDEN` (0x01): never show a prompt. A background
    /// service or an unattended launch must not block on a dialog.
    const UI_FORBIDDEN: u32 = 0x0000_0001;

    pub fn protect(entropy: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        if data.is_empty() {
            return Err(SecretStoreError::Protected("empty secret".into()));
        }
        let ent = blob(entropy);
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        let ok = unsafe {
            CryptProtectData(
                &blob(data),
                std::ptr::null(),
                &ent,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            return Err(SecretStoreError::Protected(
                "CryptProtectData failed".into(),
            ));
        }
        let bytes = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec() };
        unsafe {
            LocalFree(out.pbData as *mut _);
        }
        Ok(bytes)
    }

    pub fn unprotect(entropy: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        if data.is_empty() {
            return Err(SecretStoreError::Unlocked);
        }
        let ent = blob(entropy);
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        let ok = unsafe {
            CryptUnprotectData(
                &blob(data),
                std::ptr::null_mut(),
                &ent,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            // Never include the OS message beyond a fixed string: it could echo
            // input, and callers only need to know it failed.
            return Err(SecretStoreError::Unlocked);
        }
        let bytes = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec() };
        unsafe {
            LocalFree(out.pbData as *mut _);
        }
        Ok(bytes)
    }
}

#[cfg(not(windows))]
mod imp {
    use super::{Result, SecretStoreError};

    pub fn protect(_entropy: &[u8], _data: &[u8]) -> Result<Vec<u8>> {
        Err(SecretStoreError::Unsupported)
    }

    pub fn unprotect(_entropy: &[u8], _data: &[u8]) -> Result<Vec<u8>> {
        Err(SecretStoreError::Unsupported)
    }
}

pub use imp::{protect, unprotect};

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn tmp_path(name: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        let mut suffix = [0u8; 6];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut suffix);
        p.push(format!("udb-secret-{}-{}", name, hex::encode(suffix)));
        std::fs::create_dir_all(&p).unwrap();
        p.join("identity.sealed")
    }

    #[test]
    fn roundtrip_recovers_the_exact_secret() {
        let path = tmp_path("roundtrip");
        let store = ProtectedSecret::new(path);
        let secret = b"deadbeefdeadbeefdeadbeefdeadbeef".to_vec();
        store.store(&secret).unwrap();
        let back = store.load().unwrap();
        assert_eq!(&back[..], &secret[..]);
        let _ = std::fs::remove_dir_all(store.path.parent().unwrap());
    }

    #[test]
    fn the_file_on_disk_is_not_the_secret() {
        let path = tmp_path("noplaintext");
        let store = ProtectedSecret::new(path.clone());
        let secret = b"9f8e7d6c5b4a3210fedcba9876543210".to_vec();
        store.store(&secret).unwrap();
        let on_disk = std::fs::read(&path).unwrap();
        let text = String::from_utf8_lossy(&on_disk);
        assert!(
            !text.contains("9f8e7d6c5b4a3210"),
            "the seed must never appear in the stored file"
        );
        assert!(!on_disk.windows(secret.len()).any(|w| w == &secret[..]));
        let _ = std::fs::remove_dir_all(store.path.parent().unwrap());
    }

    #[test]
    fn wrong_entropy_cannot_unlock() {
        let suffix = [7u8; 16];
        let blob = protect(&full_entropy(&suffix), b"seed-bytes").unwrap();
        let err = unprotect(&full_entropy(&[8u8; 16]), &blob).unwrap_err();
        assert!(matches!(err, SecretStoreError::Unlocked));
        // And the correct entropy still works.
        assert_eq!(&unprotect(&full_entropy(&suffix), &blob).unwrap()[..], b"seed-bytes");
    }

    #[test]
    fn tampered_blob_is_rejected_not_returned() {
        let path = tmp_path("tamper");
        let store = ProtectedSecret::new(path);
        store.store(b"some-seed").unwrap();
        let mut blob = std::fs::read(&store.path).unwrap();
        let last = blob.len() - 5;
        blob[last] ^= 0xFF;
        std::fs::write(&store.path, &blob).unwrap();
        assert!(matches!(store.load().unwrap_err(), SecretStoreError::Unlocked));
        let _ = std::fs::remove_dir_all(store.path.parent().unwrap());
    }

    #[test]
    fn missing_secret_is_reported_not_generated() {
        let path = tmp_path("missing");
        let store = ProtectedSecret::new(path);
        assert!(matches!(store.load().unwrap_err(), SecretStoreError::Missing));
        assert!(!store.exists());
    }

    #[test]
    fn plaintext_file_is_adopted_then_deleted() {
        let path = tmp_path("migrate");
        let dir = path.parent().unwrap().to_path_buf();
        let legacy = dir.join("identity.json");
        std::fs::write(
            &legacy,
            br#"{"name":"Windows","seed":"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"}"#,
        )
        .unwrap();

        let store = ProtectedSecret::new(path);
        let migrated = store.migrate_plaintext(&legacy).unwrap();
        assert!(migrated.is_some(), "the legacy secret must come back");
        assert!(!legacy.exists(), "the plaintext copy must be gone");
        assert!(store.exists());
        let reopened = store.load().unwrap();
        assert_eq!(&migrated.unwrap()[..], &reopened[..]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn migrating_nothing_is_not_an_error() {
        let path = tmp_path("nomigrate");
        let store = ProtectedSecret::new(&path);
        let dir = path.parent().unwrap();
        assert!(store.migrate_plaintext(&dir.join("absent.json")).unwrap().is_none());
    }

    #[test]
    fn survives_reopen_of_the_same_path() {
        let path = tmp_path("reopen");
        {
            let store = ProtectedSecret::new(path.clone());
            store.store(b"persisted-seed").unwrap();
        }
        // A brand new handle to the same files must read the same secret: this is
        // the application-restart case.
        let reopened = ProtectedSecret::new(path.clone());
        assert_eq!(&reopened.load().unwrap()[..], b"persisted-seed");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn empty_secret_is_refused() {
        assert!(protect(b"entropy", b"").is_err());
    }
}
