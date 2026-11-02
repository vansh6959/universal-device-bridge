# Security model

## Identity & trust
- Each device holds a long-lived **Ed25519 key pair** (`udb-core::Identity`) as
  its identity, and a self-signed **CA certificate** whose bytes are the TLS pin.
- The device ID is the hex of the Ed25519 public key.

## Pairing
- Out-of-band QR carries only bootstrap material: a one-time 256-bit secret, a
  session id, an endpoint hint, the device id and the SHA-256 of the offered CA.
  No private key material is in the QR (PROTOCOL.md fixes the format).
- The secret is proven with **SPAKE2+** (RFC 9383, P-256/SHA-256 suite), so the
  channel is authenticated before any pin is trusted. Roles are protocol-correct:
  the device that showed the QR is the verifier and holds only `(w0, L)`; the
  scanner is the prover.
- Both users must approve, and the approvals are frames inside the frozen
  SPAKE2+ context — consent is cryptographically bound, not merely displayed
  (ADR 7).
- The offer is single-use, expires after 120 s, and failed attempts are rate
  limited per source address. The secret is zeroized on drop and redacted from
  `Debug`, so it cannot reach a log.
- The pairing handshake itself does **not** validate the server certificate; the
  TLS exporter transcript is folded into the SPAKE2+ context instead, so a
  substituted certificate or pin breaks key confirmation (ADR 6).

## Cryptographic dependency, stated honestly
- No publicly audited SPAKE2+ implementation exists, and there is no vetted
  JVM/Kotlin one at all. We pin `pakery-spake2plus =0.6.2` exactly, re-run the
  RFC 9383 Appendix C.1 vectors in this repo's own suite, and add negative tests.
  It is **not audited**; its author is unaffiliated and its adoption is small
  (ADR 5). Treat that as an accepted, documented risk, not as a solved problem.
- Android runs the same Rust pairing code through a native `libudb_ffi.so`, so
  the two platforms cannot disagree about the PAKE. This adds build output to the
  APK, which is a supply-chain surface to keep in mind when releasing.

## Transport
- TLS 1.3 (rustls / platform TLS). A paired client trusts **only** stored paired
  CA certificates, so an un-paired device fails the handshake — enforced and
  tested (`wrong_pin_fails_handshake`, `paired_devices_reconnect_over_pinned_tls`,
  `an_unpaired_device_cannot_open_a_session`, `revoked_device_can_no_longer_reconnect`).
- Application-layer identity binding signs the session transcript (both nonces +
  channel binding + both keys), so a valid pin cannot be traded for a different
  device's identity.
- `Connected` requires all of: live socket, pinned TLS verified, identity
  signature verified, heartbeat answered within 20 s.
- The established-session channel binding uses the fixed exporter context
  `udb-session-v1` on every platform. It is pinned by a test on both sides,
  because two implementations that choose different contexts produce a session
  neither can authenticate.

## Diagnostics, stated as a security property

Both apps log a structured session lifecycle line (`udb-session … sid=…`) so a
connection can be followed across two devices. The fields are ids, frame names,
counters and wall-clock milliseconds. Never in it, and never in any pairing or
session log, is the QR bootstrap secret, an Ed25519 seed or private key, a TLS
exporter value, `K_shared`, a signature, or certificate bytes.

Failure reporting is deliberately coarse: a pairing failure publishes the session
id, the engine phase, the inbound frame type and a short code. Internal error
strings stay in the returned `Err` for the local caller and are never sent to the
peer.

Because `{:?}`/`toString` is how secrets leak by accident, the types that carry
the pairing secret implement `Debug` by hand and redact it (`QrOffer`,
`ParsedQr`; `LocalMaterial` derives no `Debug` at all), and a test asserts that
formatting a real emitted offer cannot contain its own secret.

## Discovery
- mDNS/NSD is never a trust signal. TXT data is validated and bounded, an entry
  becomes `Available` only after a real TCP probe, and nothing discovered is
  auto-paired or written to the store (ADR 8).

## Storage
- SQLite schema version 2 stores device id, public key, pin (CA DER) and hash,
  trust status, first-paired / last-seen / last-connected, protocol version and
  non-secret pairing provenance. There is deliberately **no** column that could
  hold a pairing secret, password, token or private key, and a test asserts the
  schema contains none of those names.
- Unpairing removes the pin, so the device can no longer complete a TLS
  handshake; revoking keeps history but drops every credential.
- Migrations are versioned and run in transactions, and upgrading a Phase 0
  database is covered by a test.
- The desktop identity seed is stored in the OS-protected app data directory
  (Phase 0 behaviour). It is a private key at rest in a user-readable file and is
  the known weak point for production hardening in Phase 8; it should move to a
  platform keystore/secure storage.
- No telemetry, no mandatory cloud, no third-party transfer API.

## Data integrity
- Every file chunk carries its own SHA-256; the receiver verifies each chunk and
  requires contiguous offsets (no gaps/reordering). The whole-file SHA-256 is
  verified at `transfer_complete`. Tamper is detected and the transfer fails.
- Enforced since M1, on both platforms, and each rule has a test that fails when it
  is removed: the chunk's `stream_id` must be the accepted stream (one transfer's
  bytes cannot be written into another's file); `offset` must equal the running byte
  count the receiver holds (a replayed chunk is refused); `seq` must equal
  `offset / chunk_size` (a renumbered chunk is refused even when its offset is
  right); and a chunk larger than the receiver's own 1 MiB bound is refused, so the
  framing limit of 8 MiB is not an invitation to allocate it.
- The receiver never trusts a declared size or digest: it hashes the bytes it wrote
  and compares. Completion is that comparison, not a byte count. The sender then
  checks the digest the receiver reports back against its own.

## Transfer trust boundary
- A transfer is only a request. The receiver validates the metadata, then **its user**
  decides; `transfer_accept{accepted: false}` means zero data frames are sent. A peer
  cannot make this device download or write anything it has not agreed to, and no
  second, unauthenticated connection is opened to move bytes — the file rides the
  session that pairing established.
- Refused and failed transfers write nothing. Fresh transfers are staged as
  `<name>.part` and renamed only after the digest matches, so a failure cannot leave
  a file that looks complete. A staged file survives only while the device can still
  prove it: a pause that was confirmed records the length and the SHA-256 of exactly
  those bytes, and that proof is re-computed from disk before anything continues. A
  `.part` that fails the proof - truncated, extended, rewritten, or belonging to no
  confirmed pause - is deleted and the resume is refused. Cleaning up what a killed
  process leaves behind belongs to restart recovery, which is not implemented.
- Filenames are the sender's claim, so they are reduced before use: the directory
  part is dropped (`../../etc/passwd` → `passwd`), control characters and Windows
  reserved characters are removed, surrounding dots and spaces are trimmed, the name
  is capped, and an empty result becomes a placeholder. Existing files are never
  overwritten — a collision takes a numbered name.
- Flow control changes pacing, not permission. `window_chunks` in an acceptance and
  the `transfer_credit` that follows it are written by the receiver after its own user
  agreed; a peer cannot use them to make this side accept or write anything, and a
  sender that ignores the window is met with a counted violation rather than a bigger
  buffer. The bound is explicit: `window_chunks × MAX_ROUTED_CHUNK_BYTES` per direction
  (16 MiB worst case, ~1 MiB at the default 64 KiB chunk), so a fast peer and a slow
  disk cannot grow a process's memory without limit.
- Pause, resume and cancel are pacing and consent, not new authority. They ride the same
  authenticated session, so only a peer this device already trusts can ask for them, and
  none of the three can make this side write, publish or overwrite anything it would not
  have agreed to without them:
  - the **receiver** owns the resume offset. `transfer_begin.resume_from` and a sender's
    own `transfer_paused` boundary are claims to check, never numbers to obey; what a
    transfer continues from is the offset the receiver flushed, re-read and hashed.
  - every control frame names the **generation** the receiver opened. A pause, boundary,
    credit grant or resume from an epoch this transfer has already left is inert, so a
    replayed or late frame from either peer cannot authorize data, reopen a finished
    transfer, or move a completed file. A credit grant issued under an epoch cannot be
    applied twice.
  - a pause is not a completion and not a disconnect: heartbeats keep running, unrelated
    control traffic keeps flowing, and a parked transfer holds no unbounded queue.
  - a cancel releases both directions and removes the staged bytes. Publication is the
    commit point, so a transfer whose verdict has already gone out is reported as
    delivered, never as cancelled - and a delivered file is never taken back.
- A session that dies during a transfer is reported as interrupted, never as paused, and
  nothing partial is published from it. Reconnect uses the Phase 1 path on the same pin;
  the resume a user then chooses is validated against the same proof as any other resume.
- Android writes to app-private storage (`files/received`, mode `0600`) and requests
  no storage permission. Received files are not opened, executed, or media-scanned.
- Both directions are covered by the same rules: Windows is now also a receiver, and
  Android also a sender. On Windows the destination directory is not a peer choice and
  not a renderer choice — the user names the full path in the native save dialog after
  seeing the offer, and the Rust command re-reads the declared size, digest and resume
  offset from the endpoint's own single-use offer cache instead of trusting arguments
  passed in from the UI. A stale or replayed stream id therefore has no metadata to act
  on. The Windows receive queue is claimed by exactly one transfer at a time and is
  returned to the session when the transfer ends, so a second concurrent receiver cannot
  split one conversation's frames.

## Filesystem safety
- Received files are written to conflict-safe unique paths, never executed, and
  validated (size + digest) before being reported as complete.
- Shared-folder browsing (Phase 6) is read-only by default and confined to
  explicitly shared roots; all path inputs are canonicalised against traversal.

## Permissions
- Remote actions (notification dismissal, media commands, file open) require an
  explicit per-device, per-capability grant stored locally and revocable.
- Android notification access and media control use only the OS-sanctioned
  APIs and permissions; nothing is captured without the user granting it.
