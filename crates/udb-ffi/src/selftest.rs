//! RFC 9383 Appendix C.1 known-answer test, reachable only through the JSON FFI
//! boundary and with no caller-supplied input.
//!
//! Why this lives here instead of only in `udb-pair-vectors`: the shipped
//! Android `libudb_ffi.so` is a different binary, built by a different linker,
//! for a different CPU. The app can call `udb_pair_vector_selftest` at startup
//! and compare the returned hex against the published vector, which proves the
//! *actual running* `.so` computes SPAKE2+ correctly on that device.
//!
//! Two consequences worth stating plainly:
//! - this needs pakery's `test-utils` (the deterministic `start_with_scalar`
//!   entry points), so the dependency here carries a feature `udb-pair` avoids;
//! - it is not caller-reachable. Every scalar, identity and context below is a
//!   constant from the RFC, so the deterministic path cannot be aimed at
//!   anything secret, and the only values it emits are already published.

use hex;
use pakery_core::crypto::CpaceGroup;
use pakery_crypto::P256Group;
use pakery_spake2plus::{compute_verifier, Prover, Verifier};
use serde_json::{json, Value};
use udb_pair::Spake2PlusP256Sha256 as Suite;

use crate::json::Code;

type Scalar = <P256Group as CpaceGroup>::Scalar;

const CONTEXT: &[u8] = b"SPAKE2+-P256-SHA256-HKDF-SHA256-HMAC-SHA256 Test Vectors";
const ID_PROVER: &[u8] = b"client";
const ID_VERIFIER: &[u8] = b"server";

// Published in the RFC, hence safe to embed and safe to echo back.
const W0: &str = "bb8e1bbcf3c48f62c08db243652ae55d3e5586053fca77102994f23ad95491b3";
const W1: &str = "7e945f34d78785b8a3ef44d0df5a1a97d6b3b460409a345ca7830387a74b1dba";
const L: &str = "04eb7c9db3d9a9eb1f8adab81b5794c1f13ae3e225efbe91ea487425854c7fc00f00bfedcbd09b2400142d40a14f2064ef31dfaa903b91d1faea7093d835966efd";
const X: &str = "d1232c8e8693d02368976c174e2088851b8365d0d79a9eee709c6a05a2fad539";
const Y: &str = "717a72348a182085109c8d3917d6c43d59b224dc6a7fc4f0483232fa6516d8b3";
const SHARE_P: &str = "04ef3bd051bf78a2234ec0df197f7828060fe9856503579bb1733009042c15c0c1de127727f418b5966afadfdd95a6e4591d171056b333dab97a79c7193e341727";
const SHARE_V: &str = "04c0f65da0d11927bdf5d560c69e1d7d939a05b0e88291887d679fcadea75810fb5cc1ca7494db39e82ff2f50665255d76173e09986ab46742c798a9a68437b048";
const CONFIRM_V: &str = "9747bcc4f8fe9f63defee53ac9b07876d907d55047e6ff2def2e7529089d3e68";
const CONFIRM_P: &str = "926cc713504b9b4d76c9162ded04b5493e89109f6d89462cd33adc46fda27527";
const K_SHARED: &str = "0c5f8ccd1413423a54f6c1fb26ff01534a87f893779c6e68666d772bfd91f3e7";

/// A 32-byte big-endian published scalar as a group scalar: the wide-bytes
/// reducer wants 64 bytes and reduces mod n, so a zero high half is exact.
fn scalar(public_hex: &str) -> Result<Scalar, Code> {
    let raw = hex::decode(public_hex).map_err(|_| Code::Internal)?;
    if raw.len() != 32 {
        return Err(Code::Internal);
    }
    let mut wide = vec![0u8; 64];
    wide[32..].copy_from_slice(&raw);
    P256Group::scalar_from_wide_bytes(&wide).map_err(|_| Code::Internal)
}

fn bytes(public_hex: &str) -> Result<Vec<u8>, Code> {
    hex::decode(public_hex).map_err(|_| Code::Internal)
}

/// Run the full C.1 protocol and report every intermediate plus whether each one
/// matched. Never called for real pairing: this is a self-check.
pub fn vector_selftest() -> Result<Value, Code> {
    let w0 = scalar(W0)?;
    let w1 = scalar(W1)?;
    let x = scalar(X)?;
    let y = scalar(Y)?;
    let l_bytes = bytes(L)?;

    let registration_ok = compute_verifier::<Suite>(&w1) == l_bytes;

    let (share_p, prover) =
        Prover::<Suite>::start_with_scalar(&w0, &w1, &x, CONTEXT, ID_PROVER, ID_VERIFIER)
            .map_err(|_| Code::AuthFailure)?;
    let (share_v, confirm_v, verifier) =
        Verifier::<Suite>::start_with_scalar(
            &share_p,
            &w0,
            &l_bytes,
            &y,
            CONTEXT,
            ID_PROVER,
            ID_VERIFIER,
        )
        .map_err(|_| Code::AuthFailure)?;

    let prover_out = prover.finish(&share_v, &confirm_v).map_err(|_| Code::AuthFailure)?;
    let verifier_out = verifier
        .finish(&prover_out.confirm_p)
        .map_err(|_| Code::AuthFailure)?;

    let share_p_hex = hex::encode(&share_p);
    let share_v_hex = hex::encode(&share_v);
    let confirm_v_hex = hex::encode(&confirm_v);
    let confirm_p_hex = hex::encode(&prover_out.confirm_p);
    let k_prover_hex = hex::encode(prover_out.session_key.as_bytes());
    let k_verifier_hex = hex::encode(verifier_out.session_key.as_bytes());

    let passed = registration_ok
        && share_p_hex == SHARE_P
        && share_v_hex == SHARE_V
        && confirm_v_hex == CONFIRM_V
        && confirm_p_hex == CONFIRM_P
        && k_prover_hex == K_SHARED
        && k_verifier_hex == K_SHARED;

    Ok(json!({
        "suite": udb_pair::SUITE_NAME,
        "passed": passed,
        "vector": "RFC9383-Appendix-C.1-SPAKE2+-P256-SHA256-HKDF-SHA256-HMAC-SHA256",
        "steps": {
            "registration": registration_ok,
            "share_p": share_p_hex == SHARE_P,
            "share_v": share_v_hex == SHARE_V,
            "confirm_v": confirm_v_hex == CONFIRM_V,
            "confirm_p": confirm_p_hex == CONFIRM_P,
            "k_shared": k_prover_hex == K_SHARED && k_verifier_hex == K_SHARED,
        },
        // Published RFC values, echoed so the harness can check them itself
        // rather than trusting a boolean from the library under test.
        "computed": {
            "share_p": share_p_hex,
            "share_v": share_v_hex,
            "confirm_v": confirm_v_hex,
            "confirm_p": confirm_p_hex,
            "k_shared": k_prover_hex,
        },
    }))
}
