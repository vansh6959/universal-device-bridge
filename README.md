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

Phase 1 (device ecosystem) is complete and Phase 2 is underway: QR pairing with SPAKE2+
and certificate pinning, a live authenticated session with heartbeats, real file transfer
in **both** directions between the Windows desktop app and the Android app, and transfer
control on top of it - pause, resume and cancel from either endpoint, with the receiver
authoritative on the offset it can prove. Each side hashes the bytes itself, each receiver
decides before a byte moves, and nothing partial is ever published. Clipboard,
notifications, media control, shared folders and device management are specified but not
yet implemented. See [DEVELOPMENT.md](./DEVELOPMENT.md) for the phase plan and
[PROTOCOL.md](./PROTOCOL.md) for the wire format.

### Verified builds (this machine, 2026-11-03)

- **Rust workspace** — `cargo test --workspace`: **199 tests pass, 0 fail**,
  including a real TLS handshake with certificate pinning, a wrong-pin rejection
  test, the pairing transcript, live-session frame demultiplexing, transfer tests
  covering both directions, the accept gate, window-based flow control, corrupted and
  reordered chunks, every refusal path, and M4's pause boundary, epoch staleness,
  resume-from-proof and cancellation races.
- **Desktop** — `npm run build` (tsc + Vite) succeeds; the release Windows binary
  builds (`apps/desktop/src-tauri/target/release/desktop.exe`, 9.3 MB).
- **Android** — `./gradlew assembleDebug testDebugUnitTest` is **BUILD
  SUCCESSFUL**: `app-debug.apk` (~33 MB) and 162 JVM tests pass, including the
  shared framing vector `00000002016869` proving the Kotlin mirror matches Rust.
- **Clippy** — `cargo clippy --workspace --all-targets`: no errors, and no warning in
  code this milestone wrote; the 19 that remain are in files it did not touch.
- **Between the two real apps** — transfers verified in both directions with
  matching SHA-256 computed independently at each end, checked afterwards by
  `Get-FileHash` and by the device's own `sha256sum`, not by the apps. Pause and
  resume were run the same way: a 100 MiB Windows → Android transfer paused at
  2,097,152 bytes on both devices, held 13 s, resumed at that offset under epoch 2 and
  delivered `f04e5862…`, and a 100 MiB Android → Windows transfer paused at 63,766,528
  bytes, held 31 s, and delivered `d3184585…` - each hash equal to the source's.
  Cancels were taken from both sides, including while paused; nothing was published and
  no staged file was left. A session torn down mid-transfer was resumed deliberately on
  the other side: 100 MiB Windows → Android paused at 5,767,168, left incomplete, then
  completed at `382e4071…` on a trusted reconnect; 100 MiB Android → Windows paused at
  12,910,592, disconnected, and after reconnecting resumed from that receiver-proven
  offset - the staged prefix hashed equal to the same length of the source before a byte
  moved - and delivered `d444a4fa508f…`, equal to the source at three independent hashes.
  Engine throughput over real TLS on loopback is unchanged by
  M4 within measurement noise (20.6–30.3 MiB/s depending on machine load, 11 MB peak
  working set at 1 GiB); a 10 s pause costs 0 ms of process CPU and moves 0 bytes.
  Through the emulator the same files have moved anywhere between 0.26 and 3.7 MB/s
  depending on how much else was driving the emulator at the time - the app's own log
  rates are quoted per run in `diary.md` - which is the emulator's network path, not the
  engine. No physical Android device was available; see
  `diary.md` for the labelled numbers and for what is still unverified.



## Build prerequisites

- **Desktop:** Rust (MSVC toolchain), Visual Studio C++ Build Tools, WebView2, Node 20+.
- **Android:** JDK 17+, Android SDK (platform + build-tools), Gradle (wrapper included).
- See [DEVELOPMENT.md](./DEVELOPMENT.md) for one-shot install commands.
