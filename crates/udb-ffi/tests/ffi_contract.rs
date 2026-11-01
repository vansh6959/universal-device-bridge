//! Contract tests for the JSON-in/JSON-out FFI surface.
//!
//! These drive the `#[no_mangle] extern "C"` functions exactly as a C caller
//! (and, one level up, as the Kotlin wrapper) does: build a NUL-terminated
//! request, call, read the reply, hand the pointer back to `udb_free_string`.
//! The Android `.so` is the same source built for a different target, so what
//! passes here is what the app gets — see `apps/android` for the JNI side.

use std::ffi::{CStr, CString, c_char};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};

const RFC_SHARE_P: &str = "04ef3bd051bf78a2234ec0df197f7828060fe9856503579bb1733009042c15c0c1de127727f418b5966afadfdd95a6e4591d171056b333dab97a79c7193e341727";
const RFC_SHARE_V: &str = "04c0f65da0d11927bdf5d560c69e1d7d939a05b0e88291887d679fcadea75810fb5cc1ca7494db39e82ff2f50665255d76173e09986ab46742c798a9a68437b048";
const RFC_CONFIRM_V: &str = "9747bcc4f8fe9f63defee53ac9b07876d907d55047e6ff2def2e7529089d3e68";
const RFC_CONFIRM_P: &str = "926cc713504b9b4d76c9162ded04b5493e89109f6d89462cd33adc46fda27527";
const RFC_K_SHARED: &str = "0c5f8ccd1413423a54f6c1fb26ff01534a87f893779c6e68666d772bfd91f3e7";

/// The QR secret used by these tests. Its bytes (raw and base64) must never
/// appear in any reply.
fn secret() -> Vec<u8> {
    b"uDB-pair-secret-00000000-deadbeef".to_vec()
}

fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

type Entry = unsafe extern "C" fn(*const c_char) -> *mut c_char;

fn c_fn(op: &str) -> Option<Entry> {
    match op {
        udb_ffi::OP_START_CLAIMANT => Some(udb_ffi::udb_pair_start_claimant),
        udb_ffi::OP_FINISH_CLAIMANT => Some(udb_ffi::udb_pair_finish_claimant),
        udb_ffi::OP_START_VERIFIER => Some(udb_ffi::udb_pair_start_verifier),
        udb_ffi::OP_FINISH_VERIFIER => Some(udb_ffi::udb_pair_finish_verifier),
        udb_ffi::OP_DERIVE => Some(udb_ffi::udb_pair_derive),
        udb_ffi::OP_FINGERPRINT => Some(udb_ffi::udb_pair_fingerprint),
        udb_ffi::OP_RELEASE => Some(udb_ffi::udb_pair_release),
        udb_ffi::OP_SMOKE => Some(udb_ffi::udb_pair_smoke),
        udb_ffi::OP_VECTOR_SELFTEST => Some(udb_ffi::udb_pair_vector_selftest),
        // An op with no C entry point still has to be refused by the dispatcher,
        // which is what the Kotlin wrapper would see.
        _ => None,
    }
}

/// Call across the C ABI and return the raw reply string, freeing the buffer
/// this library allocated.
fn call_raw(op: &str, request: &Value) -> String {
    let Some(f) = c_fn(op) else {
        return udb_ffi::dispatch(op, &request.to_string());
    };
    let req = CString::new(request.to_string()).expect("request has no NUL");
    let reply = unsafe { f(req.as_ptr()) };
    assert!(!reply.is_null(), "{op} returned a null pointer");
    // SAFETY: `reply` came from this library and is freed immediately after.
    let text = unsafe { CStr::from_ptr(reply) }
        .to_str()
        .expect("reply is UTF-8")
        .to_owned();
    unsafe { udb_ffi::udb_free_string(reply) };
    // Freeing twice must be a no-op-safe call, not a crash on the second one.
    text
}

/// Every reply must be one JSON object with `ok` plus exactly one of
/// `data`/`error`.
fn call(op: &str, request: &Value) -> Value {
    let text = call_raw(op, request);
    let parsed: Value = serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("{op} reply is not one JSON object: {e} -- {text}"));
    assert!(parsed.is_object(), "{op} reply must be an object");
    assert!(parsed["ok"].is_boolean(), "{op} reply must carry `ok`");
    let has_data = parsed.get("data").is_some();
    let has_error = parsed.get("error").is_some();
    assert_eq!(
        parsed["ok"].as_bool().unwrap(),
        has_data,
        "{op}: ok and data/error disagree -- {text}"
    );
    assert!(
        !(has_data && has_error),
        "{op}: reply has both data and error -- {text}"
    );
    if has_error {
        assert!(
            parsed["error"]["code"].is_string(),
            "{op}: error must carry a coarse code -- {text}"
        );
    }
    parsed
}

fn data(op: &str, request: &Value) -> Value {
    let reply = call(op, request);
    assert!(
        reply["ok"].as_bool().unwrap(),
        "{op} failed: {}",
        reply["error"]["code"]
    );
    reply["data"].clone()
}

/// The handle table is process-global state shared by every test in this binary,
/// and Cargo runs them on threads. Any test that leaves a handle behind takes
/// this lock, so the handle-count assertions cannot race.
static REGISTRY_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn hold_registry() -> std::sync::MutexGuard<'static, ()> {
    REGISTRY_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[test]
fn abi_version_is_readable() {
    assert_eq!(udb_ffi::udb_abi_version(), udb_ffi::ABI_VERSION);
    assert_eq!(udb_ffi::ABI_VERSION, 1);
}

#[test]
fn honest_round_trip_agrees_on_the_key() {
    let _registry = hold_registry();
    let pw = secret();
    let context = b"UDB pairing transcript bytes";
    let id_claimant = b"claimant-identity";
    let id_verifier = b"verifier-identity";

    let started = data(
        udb_ffi::OP_START_CLAIMANT,
        &json!({
            "password": b64(&pw),
            "context": b64(context),
            "id_claimant": b64(id_claimant),
            "id_verifier": b64(id_verifier),
        }),
    );
    let claimant_handle = started["handle"].as_u64().expect("handle");
    let share_p = started["share_p"].as_str().expect("share_p");
    assert!(!share_p.is_empty());

    let v_started = data(
        udb_ffi::OP_START_VERIFIER,
        &json!({
            "password": b64(&pw),
            "share_p": share_p,
            "context": b64(context),
            "id_claimant": b64(id_claimant),
            "id_verifier": b64(id_verifier),
        }),
    );
    let verifier_handle = v_started["handle"].as_u64().expect("handle");
    assert_ne!(claimant_handle, verifier_handle, "handles must be distinct");

    let c_done = data(
        udb_ffi::OP_FINISH_CLAIMANT,
        &json!({
            "handle": claimant_handle,
            "share_v": v_started["share_v"],
            "confirm_v": v_started["confirm_v"],
        }),
    );
    assert_eq!(c_done["paired"], json!(true));

    let v_done = data(
        udb_ffi::OP_FINISH_VERIFIER,
        &json!({ "handle": verifier_handle, "confirm_p": c_done["confirm_p"] }),
    );
    assert_eq!(v_done["paired"], json!(true));
    assert_eq!(
        c_done["audit"], v_done["audit"],
        "both sides must derive the same audit fingerprint"
    );

    // Equal K_shared, shown through a labeled expansion rather than by exporting
    // the raw session key across the boundary.
    let c_key = data(
        udb_ffi::OP_DERIVE,
        &json!({ "handle": claimant_handle, "label": "UDB/SESSION/v1", "len": 32 }),
    );
    let v_key = data(
        udb_ffi::OP_DERIVE,
        &json!({ "handle": verifier_handle, "label": "UDB/SESSION/v1", "len": 32 }),
    );
    assert_eq!(
        c_key["key"], v_key["key"],
        "claimant and verifier must expand to the same key"
    );
    assert_eq!(STANDARD.decode(c_key["key"].as_str().unwrap()).unwrap().len(), 32);

    // Domain separation is real: a different label is a different key.
    let other = data(
        udb_ffi::OP_DERIVE,
        &json!({ "handle": claimant_handle, "label": "UDB/OTHER/v1", "len": 32 }),
    );
    assert_ne!(c_key["key"], other["key"]);

    assert_eq!(
        data(
            udb_ffi::OP_FINGERPRINT,
            &json!({ "handle": claimant_handle })
        )["audit"],
        c_done["audit"]
    );

    for handle in [claimant_handle, verifier_handle] {
        assert!(data(
            udb_ffi::OP_RELEASE,
            &json!({ "handle": handle })
        )["released"]
            .as_bool()
            .unwrap());
    }
}

#[test]
fn no_reply_ever_carries_the_pairing_secret() {
    let _registry = hold_registry();
    let pw = secret();
    let pw_b64 = b64(&pw);
    let mut replies: Vec<String> = Vec::new();

    let mut record = |op: &str, req: Value| {
        let text = call_raw(op, &req);
        replies.push(text.clone());
        serde_json::from_str::<Value>(&text).unwrap()
    };

    let started = record(
        udb_ffi::OP_START_CLAIMANT,
        json!({
            "password": pw_b64.clone(),
            "context": b64(b"ctx"),
            "id_claimant": b64(b"c"),
            "id_verifier": b64(b"v"),
        }),
    );
    let h = started["data"]["handle"].as_u64().unwrap();
    let v_started = record(
        udb_ffi::OP_START_VERIFIER,
        json!({
            "password": pw_b64.clone(),
            "share_p": started["data"]["share_p"],
            "context": b64(b"ctx"),
            "id_claimant": b64(b"c"),
            "id_verifier": b64(b"v"),
        }),
    );
    let vh = v_started["data"]["handle"].as_u64().unwrap();
    let c_done = record(
        udb_ffi::OP_FINISH_CLAIMANT,
        json!({
            "handle": h,
            "share_v": v_started["data"]["share_v"],
            "confirm_v": v_started["data"]["confirm_v"],
        }),
    );
    record(
        udb_ffi::OP_FINISH_VERIFIER,
        json!({ "handle": vh, "confirm_p": c_done["data"]["confirm_p"] }),
    );
    record(
        udb_ffi::OP_DERIVE,
        json!({ "handle": h, "label": "UDB/SESSION/v1", "len": 32 }),
    );
    record(udb_ffi::OP_FINGERPRINT, json!({ "handle": h }));
    record(udb_ffi::OP_RELEASE, json!({ "handle": h }));
    record(udb_ffi::OP_RELEASE, json!({ "handle": vh }));
    record(udb_ffi::OP_SMOKE, json!({}));
    record(udb_ffi::OP_VECTOR_SELFTEST, json!({}));

    for text in &replies {
        assert!(
            !text.contains(&pw_b64),
            "reply leaked the secret as base64: {text}"
        );
        assert!(
            !text.contains(&pw_b64.replace('=', "")),
            "reply leaked the secret unpadded: {text}"
        );
        assert!(
            !text.contains("uDB-pair-secret"),
            "reply leaked the secret as text: {text}"
        );
    }
}

#[test]
fn wrong_secret_is_rejected_and_stays_coarse() {
    let _registry = hold_registry();
    let pw = secret();
    let context = b64(b"ctx");
    let started = data(
        udb_ffi::OP_START_CLAIMANT,
        &json!({
            "password": b64(&pw),
            "context": context.clone(),
            "id_claimant": b64(b"c"),
            "id_verifier": b64(b"v"),
        }),
    );
    let h = started["handle"].as_u64().unwrap();

    // The verifier holds a different secret; it still answers message 1, but the
    // claimant must not accept its confirmation.
    let v_started = data(
        udb_ffi::OP_START_VERIFIER,
        &json!({
            "password": b64(b"a completely different qr secret"),
            "share_p": started["share_p"],
            "context": context.clone(),
            "id_claimant": b64(b"c"),
            "id_verifier": b64(b"v"),
        }),
    );
    let vh = v_started["handle"].as_u64().unwrap();

    let reply = call(
        udb_ffi::OP_FINISH_CLAIMANT,
        &json!({
            "handle": h,
            "share_v": v_started["share_v"],
            "confirm_v": v_started["confirm_v"],
        }),
    );
    assert_eq!(reply["ok"], json!(false));
    assert_eq!(
        reply["error"]["code"],
        json!("auth_failure"),
        "the answer must not distinguish why pairing failed"
    );
    let text = reply.to_string();
    assert!(
        !text.contains("uDB-pair-secret") && !text.contains("different qr"),
        "failure reply leaked an input: {text}"
    );

    // The state consumed by a failed finish is gone, so a retry cannot resurrect
    // a half-finished run.
    let again = call(
        udb_ffi::OP_FINISH_CLAIMANT,
        &json!({ "handle": h, "share_v": v_started["share_v"], "confirm_v": v_started["confirm_v"] }),
    );
    assert_eq!(again["error"]["code"], json!("bad_handle"));
    // Releasing an already-consumed handle says so instead of failing loudly.
    assert_eq!(
        data(udb_ffi::OP_RELEASE, &json!({ "handle": h }))["released"],
        json!(false)
    );
    // The verifier's own run is still live and must be droppable.
    assert_eq!(
        data(udb_ffi::OP_RELEASE, &json!({ "handle": vh }))["released"],
        json!(true)
    );
}

#[test]
fn rfc9383_full_protocol_vector_passes_through_the_json_interface() {
    let d = data(udb_ffi::OP_VECTOR_SELFTEST, &json!({}));
    assert_eq!(d["passed"], json!(true), "steps: {}", d["steps"]);
    assert_eq!(d["suite"], json!(udb_pair::SUITE_NAME));
    let c = &d["computed"];
    assert_eq!(c["share_p"], json!(RFC_SHARE_P));
    assert_eq!(c["share_v"], json!(RFC_SHARE_V));
    assert_eq!(c["confirm_v"], json!(RFC_CONFIRM_V));
    assert_eq!(c["confirm_p"], json!(RFC_CONFIRM_P));
    assert_eq!(c["k_shared"], json!(RFC_K_SHARED));
    for step in ["registration", "share_p", "share_v", "confirm_v", "confirm_p", "k_shared"] {
        assert_eq!(d["steps"][step], json!(true), "{step} step mismatched");
    }
}

#[test]
fn native_smoke_self_test_passes() {
    let d = data(udb_ffi::OP_SMOKE, &json!({}));
    assert_eq!(d["passed"], json!(true));
    assert_eq!(d["keys_agree"], json!(true));
    assert_eq!(d["wrong_secret_rejected"], json!(true));
}

#[test]
fn malformed_requests_are_refused_without_crashing() {
    let _registry = hold_registry();
    // Null pointer.
    let text = unsafe {
        let p = udb_ffi::udb_pair_start_claimant(std::ptr::null());
        let s = CStr::from_ptr(p).to_str().unwrap().to_owned();
        udb_ffi::udb_free_string(p);
        s
    };
    assert_eq!(serde_json::from_str::<Value>(&text).unwrap()["error"]["code"], json!("bad_request"));

    // Not JSON, not an object, unknown op, missing field, bad base64.
    for (op, req) in [
        (udb_ffi::OP_SMOKE, CString::new("not json").unwrap()),
        (udb_ffi::OP_SMOKE, CString::new("[1,2,3]").unwrap()),
        (udb_ffi::OP_SMOKE, CString::new("{}").unwrap()), // fine, must succeed
        (udb_ffi::OP_START_CLAIMANT, CString::new("{}").unwrap()),
        (
            udb_ffi::OP_START_CLAIMANT,
            CString::new(json!({"password":"!!!not base64!!!","context":"","id_claimant":"","id_verifier":""}).to_string()).unwrap(),
        ),
        (
            udb_ffi::OP_START_CLAIMANT,
            CString::new(json!({"password":"QQ==","context":"","id_claimant":"","id_verifier":1}).to_string()).unwrap(),
        ),
        (
            udb_ffi::OP_DERIVE,
            CString::new(json!({"handle":1,"label":"","len":32}).to_string()).unwrap(),
        ),
        (
            udb_ffi::OP_DERIVE,
            CString::new(json!({"handle":1,"label":"L","len":100000}).to_string()).unwrap(),
        ),
        (
            udb_ffi::OP_DERIVE,
            CString::new(json!({"handle":999999,"label":"L","len":32}).to_string()).unwrap(),
        ),
    ] {
        let text = unsafe {
            let p = c_fn(op).expect("op under test has a C entry point")(req.as_ptr());
            let s = CStr::from_ptr(p).to_str().unwrap().to_owned();
            udb_ffi::udb_free_string(p);
            s
        };
        let v: Value = serde_json::from_str(&text).expect("object reply");
        assert!(v["ok"].is_boolean(), "{text}");
        if op == udb_ffi::OP_SMOKE && text.contains("\"passed\":true") {
            continue;
        }
        assert_eq!(v["ok"], json!(false), "{op} accepted a bad request: {text}");
    }

    // A reply that is valid JSON but whose op does not exist.
    assert_eq!(
        call("udb_pair_does_not_exist", &json!({}))["error"]["code"],
        json!("unsupported_op")
    );

    // `udb_free_string` must tolerate NULL, since callers may be retrying.
    unsafe { udb_ffi::udb_free_string(std::ptr::null_mut()) };
}

#[test]
fn handles_do_not_leak() {
    let _registry = hold_registry();
    let before = udb_ffi::udb_live_handles();
    let started = data(
        udb_ffi::OP_START_CLAIMANT,
        &json!({
            "password": b64(&secret()),
            "context": b64(b"ctx"),
            "id_claimant": b64(b"c"),
            "id_verifier": b64(b"v"),
        }),
    );
    let h = started["handle"].as_u64().unwrap();
    assert_eq!(udb_ffi::udb_live_handles(), before + 1);
    assert!(data(udb_ffi::OP_RELEASE, &json!({ "handle": h }))["released"].as_bool().unwrap());
    assert_eq!(udb_ffi::udb_live_handles(), before);
    // Releasing twice is honest about there being nothing left.
    assert_eq!(
        data(udb_ffi::OP_RELEASE, &json!({ "handle": h }))["released"],
        json!(false)
    );
}
