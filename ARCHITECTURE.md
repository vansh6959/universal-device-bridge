# Architecture

## Layers

```
┌─────────────────────────┐   ┌──────────────────────────┐
│  apps/desktop (Tauri)   │   │   apps/android (Compose) │
│  React UI + Rust glue   │   │  Kotlin UI + networking  │
└───────────┬─────────────┘   └───────────┬──────────────┘
            │ invoke()                     │ JNI
┌───────────▼──────────────┐   ┌──────────▼───────────────┐
│  crates/udb-net          │   │ crates/udb-ffi (cdylib)  │
│  discovery · TLS · sess  │   │  same pairing crypto,    │
│  pairing state machine   │   │  JSON-in / JSON-out      │
└───────────┬──────────────┘   └──────────┬───────────────┘
            │                              │
┌───────────▼──────────────────────────────▼──────────────┐
│  crates/udb-pair  SPAKE2+ (RFC 9383) wrapper            │
│  crates/udb-core  identity · pairing secret · SQLite    │
│  crates/udb-proto framing · envelopes · transcript rule  │
└───────────────────────────────┬─────────────────────────┘
                                │
                   protocol/ (JSON Schema + vectors)
```

The **protocol** is the contract. Rust is authoritative for the desktop; Kotlin
mirrors the same framing, envelopes and transcript in
`apps/android/.../Protocol.kt`, and both are validated against
`protocol/vectors`. Pairing crypto is **not** mirrored: Android links the same
Rust `udb-pair` code through `libudb_ffi.so`, because no vetted JVM SPAKE2+
exists (ADR 5). A Kotlin/Rust reimplementation split is deliberately avoided.

## Module responsibilities

- **udb-proto** — no I/O. Frame codec (`u32 len | kind | payload`), control
  envelope, typed message payloads, data chunk with SHA-256, and the canonical
  pairing transcript + identity-binding blob. Pure and tested on both platforms.
- **udb-core** — Ed25519 device identity, the ephemeral pairing secret/registry
  (single-use, expiring, rate limited, zeroized, never persisted) and the SQLite
  store (devices with trust + pins, transfers, non-secret pairing audit) with
  versioned migrations. No networking.
- **udb-pair** — the pinned SPAKE2+ cipher: RFC 9383 roles, verifier record,
  key confirmation and domain-separated key expansion.
- **udb-ffi** — the Android boundary for `udb-pair`: one JNI dispatch entry,
  JSON contract, coarse error codes, `catch_unwind`, and a runtime self-test
  that re-runs the RFC vectors on the device.
- **udb-net** — mDNS discovery, rustls TLS with certificate pinning, the framed
  `Session`, the pairing state machine, session authentication for paired peers,
  heartbeats and the device state machine. This is where LAN and, later, remote
  (WebRTC/relay) connectivity plug in behind a common `Session`.

## Pairing and session flow

See `PROTOCOL.md` for the normative 12-message order. In short: QR carries a
one-time high-entropy secret; both `identity_offer`s and both user approvals are
folded into the SPAKE2+ context, so consent is cryptographic rather than
cosmetic (ADR 7); the TLS exporter binds the transcript to the actual
connection, which is what lets pairing run before a pin exists (ADR 6); the
peer's Ed25519 key is then proven by a signature over the frozen context plus
`SHA-256(K_shared)`. Afterwards every connection is pinned TLS plus the same
identity binding on fresh nonces, and `Connected` additionally requires a live
heartbeat.

**The socket that paired is the socket that runs the session.** When a pairing run
completes, both platforms hand the same connection to their long-lived session
loop rather than opening a second one: Windows through `serve_live`, Android
through `SessionConnection.adopted`. This is not an optimisation. The peer is
already pinging that socket, and a side that drops it to dial elsewhere leaves the
session to be declared lost seconds after a pairing that looked perfect — which is
exactly what it did. Heartbeat traffic never requires a new connection.

**Device lists derive from trust, not from a state string.** `DeviceView::paired`
is true when and only when a trusted record exists, and each app partitions its
lists on that fact. A transient flag left behind by one failed handshake is not a
device, so `view_for` refuses to render a row for an id that is neither trusted,
nor live, nor pairing, nor currently discovered. Without this, the same phone can
read `Connected` under "Paired" and `Offline` under "Nearby" at the same moment.

**A reconnect endpoint is only an address this device actually dialled.** An
inbound peer address is an observation, and behind NAT it is routinely not
dialable back, so it is never stored as a reconnect target; discovery remains the
source of truth for peers this side initiates to, and a failed dial reports the
address it tried.

## Connectivity model

- **LAN**: mDNS discovery + direct TCP + TLS. Never leaves the network.
- **Remote (Phase 7)**: a `ConnectivityProvider` interface with two impls —
  direct P2P (ICE/NAT traversal) and an optional relay. The relay is behind a
  replaceable provider trait so no vendor is baked in and none is mandatory.

## Decisions

See `docs/adr/`: length-prefixed binary framing over TLS; CA-per-device
pinning; SQLite as the only persistence; protocol vectors as the cross-language
oracle; SPAKE2+ dependency selection (5); pairing channel binding (6); consent
inside the transcript (7); discovery is not identity (8).
