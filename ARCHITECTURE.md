# Architecture

## Layers

```
┌─────────────────────────┐   ┌──────────────────────────┐
│  apps/desktop (Tauri)   │   │   apps/android (Compose) │
│  React UI + Rust glue   │   │   Kotlin UI + networking │
└───────────┬─────────────┘   └────────────┬─────────────┘
            │ invoke()                      │
┌───────────▼───────────────────────────────▼─────────────┐
│  crates/udb-net   discovery · TLS transport · transfer   │
│  crates/udb-core  identity · pairing state · SQLite      │
│  crates/udb-proto framing · envelopes · message types    │
└───────────────────────────────┬──────────────────────────┘
                                 │
                    protocol/ (JSON Schema + vectors)
```

The **protocol** is the contract. Rust is authoritative for the desktop; Kotlin
mirrors the same framing and JSON in `apps/android/.../Protocol.kt`, and both
are validated against `protocol/vectors`.

## Module responsibilities

- **udb-proto** — no I/O. Frame codec (`u32 len | kind | payload`), control
  envelope, typed message payloads, data chunk with SHA-256. Pure and unit
  tested on both platforms.
- **udb-core** — Ed25519 device identity, pairing state, and the SQLite store
  (devices, transfers) with versioned migrations. No networking.
- **udb-net** — mDNS discovery, rustls TLS with certificate pinning, the framed
  `Session`, and the resumable chunked transfer engine. This is where LAN and,
  later, remote (WebRTC/relay) connectivity plug in behind a common `Session`.

## Connectivity model

- **LAN**: mDNS discovery + direct TCP + TLS. Never leaves the network.
- **Remote (Phase 7)**: a `ConnectivityProvider` interface with two impls —
  direct P2P (ICE/NAT traversal) and an optional relay. The relay is behind a
  replaceable provider trait so no vendor is baked in and none is mandatory.

## Decisions

See `docs/adr/`. Key ones: length-prefixed binary framing over TLS; CA-per-device
pinning; SQLite as the only persistence; protocol vectors as the cross-language
test oracle.
