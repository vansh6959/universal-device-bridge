# 6. Pairing over a not-yet-pinnable TLS channel, bound by the exporter

Date: 2026-11-01
Status: accepted

## Context
At pairing time the peer's CA is by definition not yet a trust anchor, so the
first connection cannot be pinned. Dropping TLS would expose the QR secret to
anyone on the LAN; accepting an unverified certificate normally enables a
man-in-the-middle. ADR 3's pinning model cannot bootstrap itself.

## Decision
Pairing runs on a real TLS 1.3 connection, and the *transcript* of that
connection authenticates the certificate:

1. The client uses a pairing-only verifier (`pairing_client_config`) that accepts
   any certificate and records the chain. This is the single place where
   certificate validation is relaxed, and it is reachable only while a pairing
   session is live.
2. Both peers derive `channel_binding` = RFC 5705 exporter output
   (`EXPORTER-udb-pair/v1`, context = the pairing `sid`, 32 bytes).
3. That value is folded into the SPAKE2+ context along with the consent frames
   and both identity keys.

The exporter is derived from the handshake transcript, which includes the
server's `CertificateVerify` over its certificate. A substitute certificate, or
a swapped CA/pin, changes the exporter, which changes the SPAKE2+ context, so
key confirmation fails on both sides. Every connection after pairing uses the
pinned `client_config` with full validation.

## Rejected alternatives
- Offline "does the leaf chain to the offered CA" check during pairing: needs a
  second X.509 path validator, and hand-rolling certificate verification is worse
  than the problem.
- A second pinned handshake immediately after pairing to prove the pin: correct,
  but it cannot be completed from an Android emulator behind NAT, which cannot
  accept inbound connections, so it would not be a symmetric test.
- Trust-on-first-use with no PAKE: exactly the attack the QR secret exists to
  prevent.

## Consequences
`Connected` for a paired device always means pinned TLS verified. The pairing
handshake alone does not validate the certificate, so the pairing code must never
be reused for session traffic; the tests assert that a substituted identity
prevents completion, and that an unpaired device cannot open a session.
Availability is judged by a real TCP probe plus the handshake, never by an
advertisement (see ADR 9).
