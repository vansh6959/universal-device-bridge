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
media_command, media_state, fs_list, fs_get, transfer_begin, transfer_accept,
transfer_complete, transfer_result, transfer_resume, transfer_cancel, ack, error,
ping, pong`. Unknown types decode to `unknown` for forward compatibility.

## Data chunk

```
stream_id u64 | seq u64 | offset u64 | final u8 | sha256[32] | data[]
```

`sha256` is the digest of `data` only. The receiver verifies every chunk and
requires three things to agree before it writes: `stream_id` must be the stream it
accepted, `offset` must equal the running byte count it holds, and `seq` must equal
`offset / chunk_size` from `transfer_begin`. A replayed chunk fails the offset test;
a renumbered chunk fails the sequence test. Each side also refuses a chunk larger
than its own bound (1 MiB) even though the framing permits 8 MiB, so a peer's choice
of chunk size cannot become a memory attack.

## Transfer lifecycle

A transfer is a conversation in which the **receiver** decides. Nothing is written,
and no byte is requested, before it says yes.

1. Sender computes the file's size and SHA-256 itself (streaming, one buffer), then
   sends `transfer_begin { stream_id, name, size, chunk_size, file_sha256, resume_from }`.
2. Receiver validates the metadata: no resume, positive chunk size, declared size
   within its ceiling, a well-formed SHA-256, and a filename that cannot escape its
   destination directory. On any failure it answers `transfer_accept { accepted:
   false, reason }` and writes nothing.
3. Receiver shows the offer to its user. The name and size shown are the sender's
   claim, not a fact. On Android the offer is a card in the app; on Windows it is a
   card in the desktop window. Neither endpoint starts writing before its user answers.
4. On the user's decision it answers `transfer_accept { stream_id, accepted, reason }`.
   A refusal costs the sender zero data frames.
5. Sender → N `data` frames; the last has `final = 1`. The sender's own control
   frames and its chunks share one ordered queue, so `transfer_complete` can never
   overtake the last chunk on the wire.
6. Receiver writes each accepted chunk into `<name>.part` and hashes the bytes as it
   goes. Interleaved `ping` frames are answered normally; `transfer_cancel` ends the
   transfer and the staged file is deleted.
7. Sender → `transfer_complete { stream_id, file_sha256 }`.
8. Receiver computes its own digest of what it actually wrote and compares it with
   both the declared digest and the completion digest, and compares the byte count
   with the declared size. Only then does it rename `<name>.part` to the final
   unique path (never overwriting an existing file).
9. Receiver → `transfer_result { stream_id, verified, expected_sha256,
   actual_sha256, received_bytes, message }`. `verified` is true only when its own
   digest matched.
10. Sender treats the transfer as delivered only when `verified` is true and the
    digest it receives back equals the one it computed. A failure leaves no file
    that could be mistaken for a complete one.

`transfer_resume` and resume semantics are not offered by either receiver: Android and
Windows both refuse `resume_from != 0`. Restart recovery is a later milestone.

## Flow control

Steps 5 and 6 above are paced, not fired. The acceptance names a window:

```json
{ "stream_id": 7, "accepted": true, "reason": null, "window_chunks": 16 }
```

`window_chunks` is how many chunks the receiver can hold without having written them
yet, and it is **equal to that side's own buffer depth** - 16 on both platforms - so a
sender that respects it cannot overflow the buffer it describes. The worst case a
session can hold is therefore `window_chunks × the 1 MiB chunk ceiling` = 16 MiB per
direction, and the typical case at the default 64 KiB chunk is 1 MiB.

As the receiver writes chunks out it returns room:

```json
{ "stream_id": 7, "chunks": 4 }
```

on the `transfer_credit` type, one grant per quarter of the window. A sender at its
window waits for the next grant instead of pushing more; a grant that never arrives
fails the transfer within the same bound every other wait uses, and a
`transfer_cancel` or `transfer_result` heard while waiting releases it immediately.
`window_chunks` of 0 or absent means the peer predates flow control and the sender
streams as it did in M1 and M2.

Dropping a chunk is not part of this design. A chunk that arrives with a window the
peer never granted is a protocol breach, counted and traced as one - and a chunk
belonging to a *different* stream, which is what a sender that gave up leaves behind,
is ignored rather than allowed to fail the transfer that came after it.

The direction of the numbers matters for what is being measured. Emulator figures
include the Android network path and the app's own disk; the loopback figures are the
engine over real TLS on one machine. They are labelled separately in `diary.md` and
never mixed in one claim.

The lifecycle is the same in both directions and runs over the one Phase 1 session.
Windows → Android writes into the Android app's private `files/received` directory;
Android → Windows writes into the directory the Windows user chose in the native
save dialog at accept time. No transfer ever opens a second socket, and the only
reader and writer of the session socket is the endpoint's own serve loop.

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
