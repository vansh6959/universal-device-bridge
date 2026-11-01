//! The one auditable boundary between UDB's SPAKE2+ pairing crypto (`udb-pair`)
//! and callers that cannot link Rust crates directly — the Android app over JNI,
//! and any other host over a C ABI.
//!
//! Design rules, all of them chosen to make the surface hard to get wrong:
//!
//! 1. JSON in, JSON out. One request string, one reply string, so there is no
//!    struct layout, no versioned field list and no pointer-passing of key
//!    material to audit. Variable-length secrets, points and confirmations are
//!    base64; handles are `u64`.
//! 2. Every reply is `{"ok":..., "data"|"error":...}` with a coarse error code
//!    ([`json::Code`]). Nothing from the crypto layer's error messages crosses.
//! 3. Replies never contain the pairing secret. The secret goes in (base64,
//!    zeroized on drop) and is used to build state that lives in the handle
//!    table; `K_shared` likewise never leaves — callers get HKDF-expanded keys
//!    for a label they name, plus a non-reversible audit fingerprint.
//! 4. No panic may unwind into a foreign frame: every entry point runs through
//!    [`guarded`], which turns a panic into `{"ok":false,"error":{"code":
//!    "internal"}}`.
//! 5. Returned C strings are allocated here and must be released by
//!    [`udb_free_string`] (which frees through the same allocator the library
//!    uses). Kotlin never guesses layout or size, and never frees Rust memory.
//!
//! Kotlin reaches the same dispatch through exactly one JNI symbol,
//! `Java_app_udb_android_UdbPairNative_nativeDispatch`, so there is one adapter
//! to audit rather than one per operation. All strings crossing JNI are ASCII
//! (base64/JSON/hex), so modified-UTF-8 concerns do not arise.

mod json;
mod registry;
mod selftest;

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_void};
use std::panic::{catch_unwind, AssertUnwindSafe};

use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::json::{b64, bytes_field, ok, pairing_failed, secret_field, str_field, u64_field, Code};
use crate::registry::Entry;
use udb_pair::{Claimant, VerifierRecord, VerifierRun};

/// Bump on any change to the op list, the reply envelope or the field names.
pub const ABI_VERSION: u32 = 1;

pub const OP_START_CLAIMANT: &str = "udb_pair_start_claimant";
pub const OP_FINISH_CLAIMANT: &str = "udb_pair_finish_claimant";
pub const OP_START_VERIFIER: &str = "udb_pair_start_verifier";
pub const OP_FINISH_VERIFIER: &str = "udb_pair_finish_verifier";
pub const OP_DERIVE: &str = "udb_pair_derive";
pub const OP_FINGERPRINT: &str = "udb_pair_fingerprint";
pub const OP_CONSENT_HASH: &str = "udb_pair_consent_hash";
pub const OP_RELEASE: &str = "udb_pair_release";
pub const OP_SMOKE: &str = "udb_pair_smoke";
pub const OP_VECTOR_SELFTEST: &str = "udb_pair_vector_selftest";

/// Caps exist so a buggy caller cannot make the crypto layer chew on gigabytes.
const MAX_SECRET: usize = 4096;
const MAX_CONTEXT: usize = 65_536;
const MAX_ID: usize = 512;
const MAX_SHARE: usize = 256;
const MAX_LABEL: usize = 128;
const MAX_DERIVE: usize = 1024;

/// The whole protocol, as a pure function of `(op, request)`. Both the C ABI and
/// the JNI adapter are thin byte-shuffling wrappers around this.
pub fn dispatch(op: &str, request: &str) -> String {
    match try_dispatch(op, request) {
        Ok(data) => ok(data),
        Err(code) => code.reply(),
    }
}

fn try_dispatch(op: &str, request: &str) -> Result<Value, Code> {
    let req: Value = serde_json::from_str(request).map_err(|_| Code::BadRequest)?;
    if !req.is_object() {
        return Err(Code::BadRequest);
    }
    match op {
        OP_START_CLAIMANT => start_claimant(&req),
        OP_FINISH_CLAIMANT => finish_claimant(&req),
        OP_START_VERIFIER => start_verifier(&req),
        OP_FINISH_VERIFIER => finish_verifier(&req),
        OP_DERIVE => derive(&req),
        OP_FINGERPRINT => fingerprint(&req),
        OP_CONSENT_HASH => consent_hash(&req),
        OP_RELEASE => release(&req),
        OP_SMOKE => smoke(),
        OP_VECTOR_SELFTEST => selftest::vector_selftest(),
        _ => Err(Code::UnsupportedOp),
    }
}

/// The device that *scanned* the QR code: the SPAKE2+ prover/claimant.
fn start_claimant(req: &Value) -> Result<Value, Code> {
    let password = secret_field(req, "password", MAX_SECRET)?;
    let context = bytes_field(req, "context", MAX_CONTEXT)?;
    let id_claimant = bytes_field(req, "id_claimant", MAX_ID)?;
    let id_verifier = bytes_field(req, "id_verifier", MAX_ID)?;

    let claimant =
        Claimant::start(&password, &context, &id_claimant, &id_verifier).map_err(|_| pairing_failed())?;
    let share_p = claimant.share().to_vec();
    let handle = registry::insert(Entry::Claimant(claimant)).ok_or(Code::Internal)?;
    Ok(json!({ "handle": handle, "share_p": b64(&share_p) }))
}

fn finish_claimant(req: &Value) -> Result<Value, Code> {
    let handle = u64_field(req, "handle")?;
    let share_v = bytes_field(req, "share_v", MAX_SHARE)?;
    let confirm_v = bytes_field(req, "confirm_v", MAX_SHARE)?;

    let claimant = match registry::take(handle) {
        Some(Entry::Claimant(c)) => c,
        Some(other) => {
            // Wrong state for this call: put it back so the caller can still
            // finish what it actually started, and answer the same way as for an
            // unknown handle.
            restore(handle, other);
            return Err(Code::BadHandle);
        }
        None => return Err(Code::BadHandle),
    };

    let done = claimant.finish(&share_v, &confirm_v).map_err(|_| pairing_failed())?;
    let audit = done.keys.audit_fingerprint();
    // Same handle id now points at the keys, so a pairing is one number.
    registry::replace(handle, Entry::Keys(done.keys));
    Ok(json!({
        "handle": handle,
        "confirm_p": b64(&done.confirm_p),
        "audit": audit,
        "paired": true,
    }))
}

/// The device that *showed* the QR code: the SPAKE2+ verifier. It builds the
/// ephemeral `(w0, L)` record from the secret and drops it when the run ends.
fn start_verifier(req: &Value) -> Result<Value, Code> {
    let password = secret_field(req, "password", MAX_SECRET)?;
    let share_p = bytes_field(req, "share_p", MAX_SHARE)?;
    let context = bytes_field(req, "context", MAX_CONTEXT)?;
    let id_claimant = bytes_field(req, "id_claimant", MAX_ID)?;
    let id_verifier = bytes_field(req, "id_verifier", MAX_ID)?;

    let record = VerifierRecord::from_password(&password).map_err(|_| pairing_failed())?;
    let run = VerifierRun::start(&record, &share_p, &context, &id_claimant, &id_verifier)
        .map_err(|_| pairing_failed())?;
    let share_v = run.share().to_vec();
    let confirm_v = run.confirm().to_vec();
    let handle = registry::insert(Entry::Verifier(run)).ok_or(Code::Internal)?;
    Ok(json!({
        "handle": handle,
        "share_v": b64(&share_v),
        "confirm_v": b64(&confirm_v),
    }))
}

fn finish_verifier(req: &Value) -> Result<Value, Code> {
    let handle = u64_field(req, "handle")?;
    let confirm_p = bytes_field(req, "confirm_p", MAX_SHARE)?;

    let run = match registry::take(handle) {
        Some(Entry::Verifier(r)) => r,
        Some(other) => {
            restore(handle, other);
            return Err(Code::BadHandle);
        }
        None => return Err(Code::BadHandle),
    };

    let keys = run.finish(&confirm_p).map_err(|_| pairing_failed())?;
    let audit = keys.audit_fingerprint();
    registry::replace(handle, Entry::Keys(keys));
    Ok(json!({ "handle": handle, "audit": audit, "paired": true }))
}

/// Domain-separated HKDF expansion of `K_shared`, kept inside the library.
fn derive(req: &Value) -> Result<Value, Code> {
    let handle = u64_field(req, "handle")?;
    let label = str_field(req, "label")?;
    if label.is_empty() || label.len() > MAX_LABEL {
        return Err(Code::BadRequest);
    }
    let len = u64_field(req, "len")?;
    if len == 0 || len > MAX_DERIVE as u64 {
        return Err(Code::BadRequest);
    }

    let keys = match registry::take(handle) {
        Some(Entry::Keys(k)) => k,
        Some(other) => {
            restore(handle, other);
            return Err(Code::BadHandle);
        }
        None => return Err(Code::BadHandle),
    };
    let out = keys.derive(label, len as usize);
    registry::replace(handle, Entry::Keys(keys));
    Ok(json!({ "handle": handle, "key": b64(&out) }))
}

/// SHA-256(context || K_shared), the value the identity-binding signature is
/// built from. K_shared stays inside the library: this is the only way a caller
/// can prove it holds the key without being handed the key.
fn consent_hash(req: &Value) -> Result<Value, Code> {
    let handle = u64_field(req, "handle")?;
    let context = bytes_field(req, "context", MAX_CONTEXT)?;
    let keys = match registry::take(handle) {
        Some(Entry::Keys(k)) => k,
        Some(other) => {
            restore(handle, other);
            return Err(Code::BadHandle);
        }
        None => return Err(Code::BadHandle),
    };
    let hash = keys.consent_hash(&context);
    registry::replace(handle, Entry::Keys(keys));
    Ok(json!({ "handle": handle, "hash": b64(&hash) }))
}

fn fingerprint(req: &Value) -> Result<Value, Code> {
    let handle = u64_field(req, "handle")?;
    let keys = match registry::take(handle) {
        Some(Entry::Keys(k)) => k,
        Some(other) => {
            restore(handle, other);
            return Err(Code::BadHandle);
        }
        None => return Err(Code::BadHandle),
    };
    let audit = keys.audit_fingerprint();
    registry::replace(handle, Entry::Keys(keys));
    Ok(json!({ "handle": handle, "audit": audit }))
}

fn release(req: &Value) -> Result<Value, Code> {
    let handle = u64_field(req, "handle")?;
    Ok(json!({ "released": registry::release(handle) }))
}

/// Always-available functional check on whatever CPU this landed on: a real
/// SPAKE2+ run through the production API, plus proof that a different secret is
/// rejected. Uses a fixed test secret, so it says nothing about a live pairing
/// and leaks nothing.
fn smoke() -> Result<Value, Code> {
    let secret = Zeroizing::new(b"UDB native smoke test".to_vec());
    let wrong = Zeroizing::new(b"UDB native smoke test, different".to_vec());
    let context = b"UDB/FFI/SMOKE/v1";
    let id_a = b"claimant";
    let id_b = b"verifier";

    let claimant = Claimant::start(&secret, context, id_a, id_b).map_err(|_| pairing_failed())?;
    let share_p = claimant.share().to_vec();
    let record = VerifierRecord::from_password(&secret).map_err(|_| pairing_failed())?;
    let run = VerifierRun::start(&record, &share_p, context, id_a, id_b)
        .map_err(|_| pairing_failed())?;
    let (share_v, confirm_v) = (run.share().to_vec(), run.confirm().to_vec());

    let done = claimant.finish(&share_v, &confirm_v).map_err(|_| pairing_failed())?;
    let keys = run.finish(&done.confirm_p).map_err(|_| pairing_failed())?;

    let agreed = done.keys.audit_fingerprint() == keys.audit_fingerprint()
        && &done.keys.derive("UDB/SMOKE/v1", 32)[..] == &keys.derive("UDB/SMOKE/v1", 32)[..];

    // Now the negative case: same transcript, wrong secret on the claimant side.
    let impostor = Claimant::start(&wrong, context, id_a, id_b).map_err(|_| pairing_failed())?;
    let impostor_share = impostor.share().to_vec();
    let honest_run = VerifierRun::start(&record, &impostor_share, context, id_a, id_b)
        .map_err(|_| pairing_failed())?;
    let rejected = impostor
        .finish(honest_run.share(), honest_run.confirm())
        .is_err();

    Ok(json!({
        "abi": ABI_VERSION,
        "suite": udb_pair::SUITE_NAME,
        "passed": agreed && rejected,
        "keys_agree": agreed,
        "wrong_secret_rejected": rejected,
    }))
}

/// Put back an entry a call had no business consuming.
fn restore(handle: u64, entry: Entry) {
    registry::replace(handle, entry);
}

// ---------------------------------------------------------------------------
// Panic containment
// ---------------------------------------------------------------------------

/// Run `f`, and answer with a coarse internal error instead of unwinding into
/// the JVM or a C frame.
fn guarded<F: FnOnce() -> String>(f: F) -> String {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(reply) => reply,
        Err(_) => Code::Internal.reply(),
    }
}

// ---------------------------------------------------------------------------
// C ABI
// ---------------------------------------------------------------------------

/// Common shape: read a NUL-terminated UTF-8 JSON request, answer with a string
/// allocated by this library and owned by the caller until `udb_free_string`.
fn call_c(op: &str, request_json: *const c_char) -> *mut c_char {
    if request_json.is_null() {
        return into_c_char(Code::BadRequest.reply());
    }
    // SAFETY: the caller promises `request_json` is a valid NUL-terminated
    // string for the duration of this call; we only read through it.
    let request = unsafe { CStr::from_ptr(request_json) };
    let Ok(request) = request.to_str() else {
        return into_c_char(Code::BadRequest.reply());
    };
    into_c_char(guarded(|| dispatch(op, request)))
}

fn into_c_char(reply: String) -> *mut c_char {
    // JSON replies carry no interior NUL (base64, hex, decimal handles); the
    // fallback is defensive, not a path a correct caller can reach.
    CString::new(reply)
        .unwrap_or_else(|_| {
            CString::new(Code::Internal.reply()).expect("error envelope has no NUL")
        })
        .into_raw()
}

/// # Safety
/// `s` must be a pointer returned by one of this library's `udb_*` calls and not
/// previously freed.
#[no_mangle]
pub unsafe extern "C" fn udb_free_string(s: *mut c_char) {
    if s.is_null() {
        return;
    }
    // Reclaims through this library's allocator: `into_raw` above took the same
    // `CString` back out of the heap, so a caller must never `free()` it.
    drop(unsafe { CString::from_raw(s) });
}

/// ABI handshake, so a stale `.so` inside an APK is a hard error rather than a
/// confusing field mismatch.
#[no_mangle]
pub extern "C" fn udb_abi_version() -> u32 {
    ABI_VERSION
}

/// Live handle count, for leak assertions in tests.
#[no_mangle]
pub extern "C" fn udb_live_handles() -> u32 {
    registry::live() as u32
}

/// Message 1 of the pairing, claimant side.
///
/// request: `{"password","context","id_claimant","id_verifier"}` (base64)
/// reply data: `{"handle","share_p"}`
/// # Safety
/// See [`udb_free_string`]: `request_json` must be a valid NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn udb_pair_start_claimant(request_json: *const c_char) -> *mut c_char {
    call_c(OP_START_CLAIMANT, request_json)
}

/// Verifies the verifier's proof and yields `confirmP`.
///
/// request: `{"handle","share_v","confirm_v"}` (base64, handle u64)
/// reply data: `{"handle","confirm_p","audit","paired"}`
/// # Safety
/// `request_json` must be a valid NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn udb_pair_finish_claimant(request_json: *const c_char) -> *mut c_char {
    call_c(OP_FINISH_CLAIMANT, request_json)
}

/// Response to message 1, verifier side.
///
/// request: `{"password","share_p","context","id_claimant","id_verifier"}`
/// reply data: `{"handle","share_v","confirm_v"}`
/// # Safety
/// `request_json` must be a valid NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn udb_pair_start_verifier(request_json: *const c_char) -> *mut c_char {
    call_c(OP_START_VERIFIER, request_json)
}

/// Verifies the claimant's proof and completes the run.
///
/// request: `{"handle","confirm_p"}`
/// reply data: `{"handle","audit","paired"}`
/// # Safety
/// `request_json` must be a valid NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn udb_pair_finish_verifier(request_json: *const c_char) -> *mut c_char {
    call_c(OP_FINISH_VERIFIER, request_json)
}

/// HKDF expansion of the session key for a caller-named label.
///
/// request: `{"handle","label","len"}`
/// reply data: `{"handle","key"}` (base64)
/// # Safety
/// `request_json` must be a valid NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn udb_pair_derive(request_json: *const c_char) -> *mut c_char {
    call_c(OP_DERIVE, request_json)
}

/// Non-reversible label for an audit row.
///
/// request: `{"handle"}` reply data: `{"handle","audit"}`
/// # Safety
/// `request_json` must be a valid NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn udb_pair_fingerprint(request_json: *const c_char) -> *mut c_char {
    call_c(OP_FINGERPRINT, request_json)
}

/// Drop a run's state (and its `K_shared`) eagerly.
///
/// request: `{"handle"}` reply data: `{"released"}`
/// # Safety
/// `request_json` must be a valid NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn udb_pair_release(request_json: *const c_char) -> *mut c_char {
    call_c(OP_RELEASE, request_json)
}

/// Functional self-check. request: `{}`
/// reply data: `{"suite","passed","keys_agree","wrong_secret_rejected"}`
/// # Safety
/// `request_json` must be a valid NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn udb_pair_smoke(request_json: *const c_char) -> *mut c_char {
    call_c(OP_SMOKE, request_json)
}

/// RFC 9383 Appendix C.1 known-answer run. request: `{}`
/// reply data: see [`selftest::vector_selftest`].
/// # Safety
/// `request_json` must be a valid NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn udb_pair_vector_selftest(request_json: *const c_char) -> *mut c_char {
    call_c(OP_VECTOR_SELFTEST, request_json)
}

// ---------------------------------------------------------------------------
// JNI adapter (the only symbol Kotlin resolves)
// ---------------------------------------------------------------------------

/// `UdbPairNative.nativeDispatch(op, requestJson)`.
///
/// # Safety
/// Called by the JVM only: `env` is a live `JNIEnv*` and the two `jstring`s are
/// either valid local references or null.
#[no_mangle]
pub unsafe extern "system" fn Java_app_udb_android_UdbPairNative_nativeDispatch(
    env: *mut c_void,
    _this: *mut c_void,
    op: *mut c_void,
    request: *mut c_void,
) -> *mut c_void {
    use jni::objects::JString;
    use jni::sys;

    let raw_env = env as *mut sys::JNIEnv;
    let raw_op = op as sys::jstring;
    let raw_req = request as sys::jstring;

    let reply: Option<sys::jstring> = catch_unwind(AssertUnwindSafe(|| {
        let mut env = jni::JNIEnv::from_raw(raw_env).ok()?;
        // Copy both arguments into owned Rust strings first: `get_string` holds
        // a mutable borrow of the environment, and we need `env` back to build
        // the reply.
        let op_str: String = env.get_string(&unsafe { JString::from_raw(raw_op) }).ok()?.into();
        let req_str: String = env
            .get_string(&unsafe { JString::from_raw(raw_req) })
            .ok()?
            .into();
        let reply = guarded(|| dispatch(&op_str, &req_str));
        // Leaking the local reference is correct here: it is this call's return
        // value, and the JVM owns it from now on.
        Some(env.new_string(reply).ok()?.into_raw())
    }))
    .ok()
    .flatten();

    // A null return only happens if the JVM handed us something unusable or the
    // panic hook fired; the Kotlin wrapper turns it into a clear error.
    reply.map(|s| s as *mut c_void).unwrap_or(std::ptr::null_mut())
}
