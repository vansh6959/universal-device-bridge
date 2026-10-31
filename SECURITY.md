# Security model

## Identity & trust
- Each device holds a long-lived **Ed25519 key pair** (`udb-core::Identity`) as
  its identity, and a self-signed **CA certificate** whose bytes are the TLS pin.
- The device ID is the hex of the Ed25519 public key.

## Pairing
- Out-of-band QR carries `{ device_id, ca_cert, host, port, one_time_token }`.
- The token is proven with a PAKE (SPAKE2+) in Phase 1 so the first handshake is
  authenticated even before the pin is trusted. Until then, treat pairing as
  trusted-network only.

## Transport
- TLS 1.3 (rustls / Conscrypt). The client trusts **only** paired CA
  certificates, so an un-paired device fails the handshake — enforced and tested
  (`wrong_pin_fails_handshake`).
- Application-layer mutual auth binds the TLS channel to the Ed25519 identity by
  signing the session transcript (nonces + peer cert), preventing a
  pin-for-identity mixup.

## Data integrity
- Every file chunk carries its own SHA-256; the receiver verifies each chunk and
  requires contiguous offsets (no gaps/reordering). The whole-file SHA-256 is
  verified at `transfer_complete`. Tamper is detected and the transfer fails.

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

## Storage
- SQLite DB and the identity key live in the OS-protected app data directory.
- No telemetry, no mandatory cloud, no third-party transfer API.
