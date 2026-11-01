//! Pairing-crypto tests for the UDB SPAKE2+ wrapper: correct RFC roles, mutual
//! confirmation, and rejection of each tampering path an on-LAN attacker has.

use udb_pair::{Claimant, PairError, PairedKeys, VerifierRecord, VerifierRun};

const CTX: &[u8] = b"pairing-transcript-hash-A";
const ID_A: &[u8] = b"claimant-ed25519-pubkey-32b";
const ID_B: &[u8] = b"verifier-ed25519-pubkey-32b-";
const SECRET: &[u8] = b"256-bit-random-from-the-qr-code";

fn flip(b: &[u8]) -> Vec<u8> {
    let mut out = b.to_vec();
    let last = out.len() - 1;
    out[last] ^= 0x01;
    out
}

fn run(pw: &[u8], ctx: &[u8], id_claimant: &[u8], id_verifier: &[u8]) -> Result<(PairedKeys, PairedKeys), PairError> {
    let claimant = Claimant::start(pw, ctx, id_claimant, id_verifier)?;
    let record = VerifierRecord::from_password(pw)?;
    let verifier = VerifierRun::start(&record, claimant.share(), ctx, id_claimant, id_verifier)?;
    let done = claimant.finish(verifier.share(), verifier.confirm())?;
    let verifier_keys = verifier.finish(&done.confirm_p)?;
    Ok((done.keys, verifier_keys))
}

#[test]
fn honest_run_agrees_on_the_session_key() {
    let (a, b) = run(SECRET, CTX, ID_A, ID_B).expect("honest pairing must succeed");
    assert_eq!(a.k_shared(), b.k_shared());
    assert_eq!(a.k_shared().len(), 32, "RFC 9383 SharedKey is 32 bytes");
    assert_ne!(a.k_shared(), SECRET, "the QR secret is never the session key");
}

#[test]
fn wrong_secret_fails_confirmation() {
    let claimant = Claimant::start(b"attacker-guessed-secret", CTX, ID_A, ID_B).unwrap();
    let record = VerifierRecord::from_password(SECRET).unwrap();
    let verifier = VerifierRun::start(&record, claimant.share(), CTX, ID_A, ID_B).unwrap();
    let err = claimant
        .finish(verifier.share(), verifier.confirm())
        .expect_err("a wrong secret must not confirm");
    assert!(matches!(err, PairError::AuthFailed));
    assert_eq!(err.wire_code(), "auth_failure");
}

#[test]
fn tampered_verifier_share_fails() {
    let claimant = Claimant::start(SECRET, CTX, ID_A, ID_B).unwrap();
    let record = VerifierRecord::from_password(SECRET).unwrap();
    let verifier = VerifierRun::start(&record, claimant.share(), CTX, ID_A, ID_B).unwrap();
    let bad_v = flip(verifier.share());
    let err = claimant
        .finish(&bad_v, verifier.confirm())
        .expect_err("a modified shareV must not be accepted");
    assert!(matches!(err, PairError::AuthFailed | PairError::BadShare));
}

#[test]
fn tampered_confirm_v_fails() {
    let claimant = Claimant::start(SECRET, CTX, ID_A, ID_B).unwrap();
    let record = VerifierRecord::from_password(SECRET).unwrap();
    let verifier = VerifierRun::start(&record, claimant.share(), CTX, ID_A, ID_B).unwrap();
    let bad_confirm = flip(verifier.confirm());
    assert!(claimant
        .finish(verifier.share(), &bad_confirm)
        .expect_err("a forged confirmV must not be accepted")
        .is_auth_failure());
}

#[test]
fn tampered_confirm_p_is_rejected_by_verifier() {
    let claimant = Claimant::start(SECRET, CTX, ID_A, ID_B).unwrap();
    let record = VerifierRecord::from_password(SECRET).unwrap();
    let verifier = VerifierRun::start(&record, claimant.share(), CTX, ID_A, ID_B).unwrap();
    let done = claimant.finish(verifier.share(), verifier.confirm()).unwrap();
    let bad_p = flip(&done.confirm_p);
    assert!(verifier
        .finish(&bad_p)
        .expect_err("a forged confirmP must not complete the run")
        .is_auth_failure());
}

/// The transcript carries the TLS channel binding, so running the same PAKE on
/// a different connection must fail even with the identical secret.
#[test]
fn different_transcript_fails() {
    let claimant = Claimant::start(SECRET, CTX, ID_A, ID_B).unwrap();
    let record = VerifierRecord::from_password(SECRET).unwrap();
    let verifier = VerifierRun::start(&record, claimant.share(), b"other-connection-ctx", ID_A, ID_B)
        .unwrap();
    assert!(claimant
        .finish(verifier.share(), verifier.confirm())
        .expect_err("channel binding must break a cross-connection run")
        .is_auth_failure());
}

/// Identities are inside the SPAKE2+ transcript, so they cannot be substituted.
#[test]
fn substituted_identity_fails() {
    let claimant = Claimant::start(SECRET, CTX, ID_A, ID_B).unwrap();
    let record = VerifierRecord::from_password(SECRET).unwrap();
    let verifier = VerifierRun::start(&record, claimant.share(), CTX, b"victim-pubkey", ID_B).unwrap();
    assert!(claimant
        .finish(verifier.share(), verifier.confirm())
        .expect_err("identity substitution must fail")
        .is_auth_failure());
}

#[test]
fn one_sided_identity_swap_is_rejected() {
    // A run where both sides agree on the identity order is just a different
    // transcript and succeeds; a run where only one side swapped must fail.
    let ok = run(SECRET, CTX, ID_B, ID_A);
    assert!(ok.is_ok(), "a consistent swap is a fresh transcript, not a failure");

    let claimant = Claimant::start(SECRET, CTX, ID_A, ID_B).unwrap();
    let record = VerifierRecord::from_password(SECRET).unwrap();
    let verifier = VerifierRun::start(&record, claimant.share(), CTX, ID_B, ID_A).unwrap();
    assert!(claimant
        .finish(verifier.share(), verifier.confirm())
        .expect_err("one-sided identity swap must fail")
        .is_auth_failure());
}

#[test]
fn each_run_produces_a_fresh_key() {
    let (a, _) = run(SECRET, CTX, ID_A, ID_B).unwrap();
    let (b, _) = run(SECRET, CTX, ID_A, ID_B).unwrap();
    assert_ne!(a.k_shared(), b.k_shared(), "ephemeral scalars must vary");
    assert_ne!(a.audit_fingerprint(), b.audit_fingerprint());
}

#[test]
fn derived_keys_are_domain_separated_and_agree_across_peers() {
    let (a, b) = run(SECRET, CTX, ID_A, ID_B).unwrap();
    assert_eq!(a.derive("UDB/session/v1", 32)[..], b.derive("UDB/session/v1", 32)[..]);
    assert_ne!(a.derive("UDB/session/v1", 32)[..], a.derive("UDB/other/v1", 32)[..]);
    assert_eq!(a.audit_fingerprint(), b.audit_fingerprint());
    assert_ne!(a.audit_fingerprint(), hex::encode(a.k_shared()));
    assert_eq!(a.audit_fingerprint().len(), 16, "8 bytes, hex");
}

#[test]
fn verifier_point_is_deterministic_per_secret() {
    let r1 = VerifierRecord::from_password(SECRET).unwrap();
    let r2 = VerifierRecord::from_password(SECRET).unwrap();
    let r3 = VerifierRecord::from_password(b"another-secret-entirely").unwrap();
    assert_eq!(r1.verifier_point(), r2.verifier_point());
    assert_ne!(r1.verifier_point(), r3.verifier_point());
    // SEC1 uncompressed point (0x04 || X || Y) for P-256, as emitted by the
    // pinned implementation. Recorded in PROTOCOL.md so the Kotlin side can
    // size its buffers; the bytes are opaque to it.
    assert_eq!(r1.verifier_point().len(), 65, "uncompressed P-256 point");
}

#[test]
fn wire_share_sizes_match_the_documented_encoding() {
    let claimant = Claimant::start(SECRET, CTX, ID_A, ID_B).unwrap();
    let record = VerifierRecord::from_password(SECRET).unwrap();
    let verifier = VerifierRun::start(&record, claimant.share(), CTX, ID_A, ID_B).unwrap();
    assert_eq!(claimant.share().len(), 65);
    assert_eq!(verifier.share().len(), 65);
    assert_eq!(verifier.confirm().len(), 32, "HMAC-SHA256 confirmV");
    let done = claimant.finish(verifier.share(), verifier.confirm()).unwrap();
    assert_eq!(done.confirm_p.len(), 32, "HMAC-SHA256 confirmP");
    assert_eq!(done.keys.k_shared().len(), 32);
}

#[test]
fn malformed_share_p_is_rejected_before_any_crypto() {
    let record = VerifierRecord::from_password(SECRET).unwrap();
    assert!(VerifierRun::start(&record, b"not-a-point", CTX, ID_A, ID_B).is_err());
    assert!(VerifierRun::start(&record, &[], CTX, ID_A, ID_B).is_err());
}
