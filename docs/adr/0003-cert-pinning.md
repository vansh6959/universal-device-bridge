# 3. Per-device CA certificate pinning

Date: 2026-11-01
Status: accepted

## Context
Devices talk directly with no central CA. We must authenticate the channel
without a public PKI.

## Decision
Each device owns a self-signed CA (its TLS pin) plus a leaf it presents. The
paired CA is the client's only trust anchor, so rustls rejects any un-paired
device at the handshake. The Ed25519 identity is bound to the channel by signing
the session transcript (Phase 1).

## Consequences
Strong, simple pinning with zero custom verifier code and no third-party CA.
Re-pairing is required if a device's CA changes. A leaf-only cert used as an
anchor is rejected by rustls (`CaUsedAsEndEntity`), hence the CA+leaf split.
