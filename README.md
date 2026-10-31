# Universal Device Bridge (UDB)

A cross-device ecosystem connecting Windows and Android over local Wi-Fi and, where possible, directly over the internet. File transfer, clipboard, notifications, media control, shared folders and device management share one versioned, encrypted protocol.

UDB is its own product. It is not a KDE Connect / LocalSend / Phone Link clone; the protocol, identity model and UI are original.

## Monorepo layout

```
universal-device-bridge/
├── apps/
│   ├── desktop/          # Tauri 2 + React + TypeScript (Windows)
│   └── android/          # Kotlin + Jetpack Compose
├── crates/               # Shared Rust: protocol, core, networking
│   ├── udb-proto/
│   ├── udb-core/
│   └── udb-net/
├── protocol/             # Language-neutral source of truth
│   ├── schema/           # JSON Schema for every control message
│   └── vectors/          # Shared test vectors (framing, pairing, hashing)
├── design/               # Shared design tokens (color/space/type)
├── docs/adr/             # Architecture Decision Records
├── scripts/              # Bootstrap + codegen + dev helpers
└── Cargo.toml            # Rust workspace
```

## Status

Phase 0 (foundation) only: identity, protocol, networking skeleton, storage, design system, and both app shells. The six product systems are specified but not yet implemented. See [DEVELOPMENT.md](./DEVELOPMENT.md) for the phase plan and [PROTOCOL.md](./PROTOCOL.md) for the wire format.

### Verified builds (this machine, 2026-11-01)

- **Rust workspace** — `cargo test --workspace`: **14 tests pass**
  (`udb-proto` 6, `udb-core` 3, `udb-net` 5). `udb-net` includes a real TLS
  handshake with certificate pinning, a wrong-pin rejection test, and a chunked
  file transfer with SHA-256 integrity + resume, all over an in-memory socket.
- **Desktop** — `npm run build` (tsc + Vite) succeeds; `cargo build` produces
  `apps/desktop/src-tauri/target/debug/desktop.exe`.
- **Android** — `./gradlew assembleDebug testDebugUnitTest` is **BUILD
  SUCCESSFUL**: `app-debug.apk` (~9.4 MB) and 3 JVM tests pass, including the
  shared framing vector `00000002016869` proving the Kotlin mirror matches Rust.


## Build prerequisites

- **Desktop:** Rust (MSVC toolchain), Visual Studio C++ Build Tools, WebView2, Node 20+.
- **Android:** JDK 17+, Android SDK (platform + build-tools), Gradle (wrapper included).
- See [DEVELOPMENT.md](./DEVELOPMENT.md) for one-shot install commands.
