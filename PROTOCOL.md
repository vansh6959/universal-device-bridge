# UDB Wire Protocol v1

Versioned, language-neutral. Rust types live in `crates/udb-proto`; the JSON
Schema in `protocol/schema` and the test vectors in `protocol/vectors` are the
cross-platform contract that Android mirrors in Kotlin.

## Transport

- TLS 1.3 (rustls on desktop, Conscrypt on Android).
- Each device has a self-signed **CA certificate** (its identity/pin) and a
  **leaf certificate** it presents. The CA is exchanged during pairing and then
  used as the sole trust anchor, so any un-paired device fails the handshake.
- Application-layer mutual authentication (Ed25519 over the session transcript)
  binds the TLS channel to the device identity — see SECURITY.md.

## Framing

Every frame is length-prefixed:

```
+----------------+---------+---------------------+
| len  (u32 BE)  | kind u8 | payload (len bytes) |
+----------------+---------+---------------------+
```

- `kind = 0x01` Control — payload is a UTF-8 JSON envelope.
- `kind = 0x02` Data — payload is a binary chunk (below).
- Limits: control ≤ 1 MiB, data ≤ 8 MiB. Oversized frames are a protocol error.

## Control envelope

```json
{ "v": 1, "type": "hello", "id": "<uuid>", "ts": 1700000000000, "payload": { } }
```

`type` values: `hello, hello_ok, capabilities, device_info, pair_start,
pair_commit, clipboard_set, clipboard_get, notify_push, notify_action,
media_command, media_state, fs_list, fs_get, transfer_begin, transfer_complete,
transfer_resume, transfer_cancel, ack, error, ping, pong`. Unknown types decode
to `unknown` for forward compatibility.

## Data chunk

```
stream_id u64 | seq u64 | offset u64 | final u8 | sha256[32] | data[]
```

`sha256` is the digest of `data` only. The receiver verifies every chunk,
requires `offset` to equal the running byte count (no gaps/reordering), and on
`transfer_complete` verifies the whole-file SHA-256.

## Transfer lifecycle

1. Sender → `transfer_begin { stream_id, name, size, chunk_size, file_sha256, resume_from }`.
2. Sender → N `data` frames from `resume_from` to EOF; last has `final = 1`.
3. Sender → `transfer_complete { stream_id, file_sha256 }`.
4. Receiver writes to a unique path (filename-conflict safe), verifies integrity,
   and replies `ack`. A resumed receiver seeds its hash from the existing bytes.

## Pairing (Phase 1)

Roles: **A = claimant** (scanned the QR, SPAKE2+ prover), **B = verifier**
(showed the QR, holds the SPAKE2+ verifier record). Pairing runs over one TLS
connection whose server certificate is *not yet* trusted; authentication comes
from the PAKE plus channel binding, and pinning starts after it succeeds.

Every frame below is recorded into the pairing transcript tagged by its sender,
in this strict order. Each side accepts exactly one message type per phase;
anything else is an invalid transition and the run fails.

| # | Direction | Type | Carries |
|---|-----------|------|---------|
| 1 | A → B | `pair_begin` | `sid`, name, platform, version range |
| 2 | B → A | `identity_offer` | Ed25519 pubkey, CA DER (the pin), pin hash, capabilities |
| 3 | A → B | `identity_offer` | same, from the other side |
| 4 | B → A | `pair_approve` | B's local user consent |
| 5 | A → B | `pair_approve` | A's local user consent |
| 6 | A → B | `pair_challenge` | SPAKE2+ shareP |
| 7 | B → A | `pair_response` | SPAKE2+ shareV + confirmV |
| 8 | A → B | `pair_confirm` | confirmP |
| 9 | A → B | `identity_auth` | Ed25519 signature over the binding blob |
| 10 | B → A | `identity_auth` | same, from the other side |
| 11 | B → A | `session_open` | session id, protocol version, heartbeat interval |
| 12 | A → B | `session_ready` | acceptance |

`pair_reject` (user declined), `auth_failure` (crypto/protocol refused) and
`disconnect` may appear at any point and end the run. `auth_failure` carries a
coarse code only — never which check failed.

### QR payload

Minimal bootstrap material only; no private key, no long-lived credential.

```
udb:1:sid=<b64url>&s=<b64url 32-byte secret>&a=<ip:port>&id=<64-hex device id>&pin=<64-hex sha256(CA DER)>&n=<url-encoded name>&p=<windows|android>&e=<unix expiry, secs>
```

Required: `sid`, `s`, `a`, `id`, `pin`, `v` (the leading `1`), `e`. The endpoint
in `a` is a hint, never trusted: the connecting side must reach it and complete
the PAKE over that channel. The offer is single-use (consumed on first attempt),
expires in 120 s by default, and failed attempts are rate limited per source.

### Transcript, channel binding and identity binding

- `channel_binding` = RFC 5705 TLS exporter
  (`export_keying_material`) with label `EXPORTER-udb-pair/v1` and context
  `sid`, 32 bytes, derived identically on both peers.
- The SPAKE2+ `context` is frozen at message 6/7 and covers: the consent
  frames only (1–5), the channel binding, and both identity public keys. It
  excludes the ephemeral shares, which SPAKE2+ folds into `T` itself, so that
  both sides necessarily agree on it.
- Ciphersuite: `SPAKE2+-P256-SHA256-HKDF-SHA256-HMAC-SHA256` (RFC 9383).
  Shares are SEC1 uncompressed P-256 points (65 bytes); confirm tags are 32.
- `identity_auth` signs `binding_blob = SHA-256("UDB/ID-BIND/v1\0" | th | u8
  len | own_pk | u8 len | peer_pk | "SID" | u32 len | sid)` where `th` is
  `SHA-256(frozen context | SHA-256(K_shared))`. Each side signs from its own
  point of view, so verification recomputes it with the keys swapped.
- Kotlin and Rust must agree byte-for-byte; `protocol/vectors/pairing.json`
  pins the transcript rule and both suites assert it.

### Established sessions

After pairing, every connection is a normal pinned TLS handshake
(`client_config` trusts only stored paired CAs). The application then binds the
long-lived identity to that connection: `hello` (device id + base64 nonce) →
`hello_ok` (session id) → `identity_auth` signing `session_binding` over both
nonces, the channel binding and both keys. The session channel binding is the
RFC 5705 exporter with the same label `EXPORTER-udb-pair/v1` and the fixed
context `udb-session-v1` — a constant, because neither peer knows the other's
session id before `hello`. Both platforms must use that exact string: an
implementation that binds with a different context authenticates on neither
side. Heartbeat is `ping`/`pong` every
5 s, and a peer silent for 20 s is declared lost. `Connected` requires socket +
verified pinned TLS + successful identity binding + live heartbeat.

A session is carried by the connection that established it: the socket a pairing
completed on becomes the session, and heartbeat traffic never requires either
peer to open a second connection. This matters because a device learned through
NAT may present an address its peer cannot dial; the already-authenticated
channel is the one that must stay alive.

## Message sizes and validation

Control frames are capped at 1 MiB and data frames at 8 MiB by the framing
layer; oversized or unknown-kind frames are rejected rather than buffered.
Payload structs are validated field by field on receipt (identity keys must be
32 bytes, device id must be the hex of the key, pin hash must match the CA DER,
version must overlap), and unknown envelope types decode to a forward-compatible
`unknown` marker instead of erroring.
