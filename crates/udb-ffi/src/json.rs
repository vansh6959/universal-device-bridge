//! Reply envelope, coarse error codes and the request-field readers for the
//! UDB pairing FFI.
//!
//! Every FFI entry point answers with exactly one JSON object:
//!
//! ```json
//! {"ok": true,  "data": { ... }}
//! {"ok": false, "error": {"code": "auth_failure"}}
//! ```
//!
//! The `code` is deliberately coarse: the crypto layer distinguishes a failed
//! key confirmation from an unparseable group element, but a caller (and
//! therefore a log line, and therefore an attacker watching one) must not. The
//! library's own messages never cross this boundary.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};
use zeroize::Zeroizing;

/// Coarse, stable, log-safe error codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    /// The request was not a JSON object, a field was missing, base64 was
    /// malformed, or a length cap was hit.
    BadRequest,
    /// The handle is unknown, already consumed, or holds the wrong state.
    BadHandle,
    /// Any cryptographic rejection, including key confirmation failure.
    AuthFailure,
    /// An internal failure (panic, poisoned lock, handle-table exhaustion).
    Internal,
    /// The named op is not one this build exports.
    UnsupportedOp,
}

impl Code {
    pub fn as_str(self) -> &'static str {
        match self {
            Code::BadRequest => "bad_request",
            Code::BadHandle => "bad_handle",
            Code::AuthFailure => "auth_failure",
            Code::Internal => "internal",
            Code::UnsupportedOp => "unsupported_op",
        }
    }

    pub fn reply(self) -> String {
        // Written explicitly: `json!` would sort the keys and put "error" first,
        // so the shipped output would not match the contract documented above.
        format!("{{\"ok\":false,\"error\":{{\"code\":\"{}\"}}}}", self.as_str())
    }
}

/// Wrap a successful payload in the reply envelope.
pub fn ok(data: Value) -> String {
    format!("{{\"ok\":true,\"data\":{}}}", data)
}

/// Any failure from `udb-pair` collapses to one code, mirroring
/// `PairError::wire_code()` in the Rust-only path.
pub fn pairing_failed() -> Code {
    Code::AuthFailure
}

/// One JSON object field, as a `&str`. Missing/null/wrong type is `BadRequest`.
pub fn str_field<'a>(req: &'a Value, key: &str) -> Result<&'a str, Code> {
    req.get(key)
        .and_then(Value::as_str)
        .ok_or(Code::BadRequest)
}

pub fn u64_field(req: &Value, key: &str) -> Result<u64, Code> {
    req.get(key).and_then(Value::as_u64).ok_or(Code::BadRequest)
}

/// A base64 field with a length cap on the decoded bytes. Public protocol
/// material (shares, confirmations, identities) uses this.
pub fn bytes_field(req: &Value, key: &str, max: usize) -> Result<Vec<u8>, Code> {
    let text = str_field(req, key)?;
    let bytes = STANDARD.decode(text.as_bytes()).map_err(|_| Code::BadRequest)?;
    if bytes.len() > max {
        return Err(Code::BadRequest);
    }
    Ok(bytes)
}

/// Like [`bytes_field`], but the result is wiped when dropped: this is the QR
/// pairing secret, and it must not outlive the call that consumed it.
pub fn secret_field(req: &Value, key: &str, max: usize) -> Result<Zeroizing<Vec<u8>>, Code> {
    Ok(Zeroizing::new(bytes_field(req, key, max)?))
}

pub fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}
