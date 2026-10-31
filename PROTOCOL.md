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

## Handshake / pairing (Phase 1)

`hello` carries device id, platform, capabilities and a nonce; `hello_ok`
returns a session id. First-time pairing uses a QR carrying
`{ device_id, ca_cert_b64, host, port, one_time_token }`. The token is proven
with a PAKE (SPAKE2+) so the channel is authenticated even before TLS pinning —
the concrete PAKE lands in Phase 1; the message shapes are already defined.
