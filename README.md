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

Phase 1 (device ecosystem) is complete and Phase 2 is underway: QR pairing with SPAKE2+ and certificate pinning, a live authenticated session with heartbeats, and real file transfer in **both** directions between the Windows desktop app and the Android app, each side hashing the bytes itself and each receiver deciding before a byte moves. Clipboard, notifications, media control, shared folders and device management are specified but not yet implemented. See [DEVELOPMENT.md](./DEVELOPMENT.md) for the phase plan and [PROTOCOL.md](./PROTOCOL.md) for the wire format.

### Verified builds (this machine, 2026-11-02)

- **Rust workspace** — `cargo test --workspace`: **168 tests pass, 0 fail**,
  including a real TLS handshake with certificate pinning, a wrong-pin rejection
  test, the pairing transcript, live-session frame demultiplexing, and transfer
  tests that cover both directions, the accept gate, window-based flow control,
  corrupted and reordered chunks, and every refusal path.
- **Desktop** — `npm run build` (tsc + Vite) succeeds; `cargo build` produces
  `apps/desktop/src-tauri/target/debug/desktop.exe`.
- **Android** — `./gradlew assembleDebug testDebugUnitTest` is **BUILD
  SUCCESSFUL**: `app-debug.apk` (~33 MB) and 143 JVM tests pass, including the
  shared framing vector `00000002016869` proving the Kotlin mirror matches Rust.
- **Between the two real apps** — transfers verified in both directions with
  matching SHA-256 computed independently at each end, checked afterwards by
  `Get-FileHash` and by the device's own `sha256sum`, not by the apps. A 32 MiB
  Windows → Android transfer, which failed three runs out of three before flow
  control, now completes three out of three with `data_dropped=0` across 1,536
  chunks. Engine throughput over real TLS on loopback reached 25.7–26.0 MiB/s at
  1 GiB; through the emulator the same files move at 2.3–3.7 MB/s, which is the
  emulator's network path, not the engine. See `diary.md` for the labelled numbers.


## Build prerequisites

- **Desktop:** Rust (MSVC toolchain), Visual Studio C++ Build Tools, WebView2, Node 20+.
- **Android:** JDK 17+, Android SDK (platform + build-tools), Gradle (wrapper included).
- See [DEVELOPMENT.md](./DEVELOPMENT.md) for one-shot install commands.
