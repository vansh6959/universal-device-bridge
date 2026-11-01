# 5. SPAKE2+ for pairing, and what "vetted" can honestly mean

Date: 2026-11-01
Status: accepted

## Context
Pairing bootstraps trust from a short-lived secret carried by a QR code. The
protocol must be a PAKE, and specifically the augmented PAKE **SPAKE2+**
(RFC 9383), because SPAKE2+ (unlike balanced SPAKE2) authenticates the two
party *identities* and the transcript inside the key agreement, which is exactly
what Phase 1 needs. No public implementation of SPAKE2+ is formally audited, and
the JVM/Android ecosystem has none at all: Conscrypt does not expose BoringSSL's
internal `spake2plus` (it has no public header), `pakery`/`spake2plus` are Rust,
and the only JVM artefact found (`spake2plus4s`) is dormant Scala.

## Decision
Use `pakery-spake2plus = "=0.6.2"`, P-256 + SHA-256 suite, pinned to an exact
version and locked by `Cargo.lock`, and run it identically on both platforms by
compiling the same Rust code into an Android cdylib (`crates/udb-ffi`).
The RFC 9383 Appendix C.1 vectors are re-run **inside this workspace**
(`crates/udb-pair-vectors`), not only upstream.

We rejected: implementing SPAKE2+ ourselves (forbidden by the project rules and
bad practice), substituting plain SPAKE2 or OPAQUE (a different protocol than
the one specified), and Matter's `spake2p` (pinned to draft-01, not RFC 9383
conformant).

## Verification actually performed
- All 15 RFC 9383 App. C.1 P-256 vectors pass locally on Windows MSVC, and now
  in this repo's test suite.
- `cargo check --target x86_64-linux-android` succeeds: the dependency tree is
  pure Rust (`p256`, `sha2`, `hkdf`, `hmac`), no C toolchain in the crypto path.
- The wrapper is `forbid(unsafe_code)` upstream; the crate ships fuzz targets,
  seeded property tests and timing harnesses that we do not run in CI.

## Consequences
The provenance is a single unmaintained-by-any-org author with ~2 stars and no
external reverse dependencies, so maintenance risk is real and the dependency is
**not audited**; SECURITY.md says so plainly. Mitigations: exact pin, vendored
vectors in our own suite, our own negative tests (wrong secret, tampered share,
tampered confirm, swapped identity, cross-connection replay), and one shared
implementation so Windows and Android cannot disagree. Android shipping a native
`.so` is a new supply-chain surface: the APK now contains Rust build output.
