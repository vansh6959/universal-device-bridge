# Development guide

## Toolchain

**Desktop (Tauri 2):**
- Rust (MSVC host) — `winget install --id Rustlang.Rustup -e`
- Visual Studio C++ Build Tools (Desktop development with C++) — 
  `winget install --id Microsoft.VisualStudio.2022.BuildTools -e --override "--quiet --wait --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"`
- WebView2 (present on Windows 11)
- Node 20+

**Android:**
- JDK 17+ — `winget install --id EclipseAdoptium.Temurin.21.JDK -e`
- Android SDK: `cmdline-tools`, then
  `sdkmanager "platform-tools" "platforms;android-35" "build-tools;35.0.0"`
- Set `ANDROID_HOME` and `apps/android/local.properties` → `sdk.dir`.
- Native pairing library (`crates/udb-ffi`) also needs the NDK and Rust targets:

```bash
sdkmanager "ndk;27.0.12077973"
rustup target add aarch64-linux-android x86_64-linux-android
cargo install cargo-ndk
```

  Rebuild both ABIs into `app/src/main/jniLibs` with `cargo ndk -o
  apps/android/app/src/main/jniLibs -t arm64-v8a -t x86_64 build --release -p
  udb-ffi` (the wrapper script in `apps/android` records the exact invocation).
  The `.so` files are committed, so a normal Gradle build does not require Rust
  or the NDK.

## Rust workspace

```bash
cargo test --workspace          # proto, core, net (real TCP+TLS pairing), pair,
                                # udb-ffi contract, RFC 9383 vectors
cargo clippy --workspace --all-targets
```

## Desktop app

```bash
cd apps/desktop
npm install
npm run build                   # tsc + vite
npm run tauri dev               # run the app
npm run tauri build             # package installers (needs bundler deps)
```
The Rust crate `apps/desktop/src-tauri` is excluded from the root workspace and
depends on the `udb-*` crates by path.

## Android app

```bash
cd apps/android
./gradlew assembleDebug         # APK: app/build/outputs/apk/debug/app-debug.apk
./gradlew testDebugUnitTest     # protocol parity tests
./gradlew installDebug          # to a connected device
```

## Real-device testing

The engineering rule is to test actual communication between physical devices.
Loopback tests (`crates/udb-net/tests/loopback.rs`, `ProtocolTest.kt`) prove the
protocol and transfer engine; Phase 1 adds a two-device LAN harness (Windows +
Android on the same Wi-Fi) as the acceptance gate for pairing, discovery and
transfers. Do not mark a capability done on loopback alone.

### What Phase 1 has and has not been verified against

Phase 1's acceptance ran the **real Windows desktop app against the real Android
app on an emulator** over the host's LAN address — not a loopback or mocked pair.
Verified there: QR pairing with both users approving, both apps reaching
`Connected`, sessions stable for 9.7 min and 5.7 min with heartbeats counted in
both directions, disconnect propagating in under 4 s, and trusted reconnection
from persisted state. **Not** verified: two physical devices. Physical-device
pairing, discovery and transfer remain an open gate; do not describe Phase 1 as
accepted on hardware.

### Emulator NAT limitation

The emulator advertises `10.0.2.16`, which the host cannot dial. So a
**Windows-initiated reconnect cannot work against an emulator** — that is the
test environment, not a session defect. Android-initiated connections work
because they are outbound through NAT. The desktop therefore never stores an
inbound peer address as a reconnect endpoint, and a failed dial reports
`endpoint unreachable (<addr>)`. Re-test the Windows-initiated direction on two
devices on the same Wi-Fi.

### Reading a session across both logs

Both apps print the same line format, so one connection is greppable by `sid=`:

```bash
grep udb-session apps/desktop/…/tauri-dev.log        # Windows (stderr)
adb logcat -d -s UdbSession:I                        # Android
```

Events: `pair_start`, `ready_sent`, `ready_recv`, `pair_done` (rekeys the pairing
sid onto the session id), `register`, `serve_start`, `ping_sent`, `ping_recv`,
`pong_sent`, `pong_recv`, `data_recv`, `data_malformed`, `data_dropped_no_consumer`,
`data_dropped_too_large`, `data_dropped_queue_full`,
`data_dropped_window_violation`, `transfer_begin`, `transfer_offer_dropped`,
`transfer_accept`, `transfer_result`, `transfer_credit`, `transfer_credit_dropped`,
`transfer_reply_dropped`, `transfer_cancel_recv`, `hb_summary`,
`disconnect_recv`, `closed`. They carry
ids, frame names, counters and timestamps only — never a secret.
`data_dropped_window_violation` is the Android reader saying the peer sent past the
window this side named; with a conforming sender it cannot happen, and it is a breach
to count, not a flow-control mechanism to rely on.

### Reading a transfer across both logs

A transfer prints its own line, `udb-transfer`, keyed by the same `sid=` as the
session it rode, so a file and its heartbeats are greppable together:

```bash
grep udb-transfer apps/desktop/…/tauri-dev.log       # Windows
adb logcat -d -s UdbSession:I | grep udb-transfer    # Android
```

Android prints `ev=offered` (with the sender's claimed name and size), then
`ev=declined`, `ev=refused`, `ev=verified` or `ev=failed`. `ev=verified` carries
the digest the device computed itself and the milliseconds it spent receiving.
When Android is the sender it prints `ev=sending` with the name and the length it
measured while hashing, then `ev=verified`, `ev=peer_declined`, `ev=send_failed`,
`ev=cancelled`, or `ev=ignored_reply` when the answer on the wire names a different
stream than the one it is waiting on.
Windows prints the outcome in the transfer card and in the command's return value.
Both transfer cards say which way the file is going.

To reproduce an acceptance run: start the desktop with `npm run tauri dev`, install
the debug APK, tap Connect on the paired device, then Send file on the desktop and
Accept on Android. Verify the received file with the OS rather than the app:

```bash
adb shell run-as app.udb.android sha256sum files/received/<name>
```

Files land in `files/received/` (app-private, mode `0600`, no storage permission).
A declined transfer creates nothing there; an interrupted one leaves only
`<name>.part`, never a published file.

For the other direction, tap Send file on the paired device card in the Android app,
pick the document with the system picker, then Accept in the Windows transfer card and
name the destination in the native save dialog. Verify on Windows with the OS:

```powershell
Get-FileHash -Algorithm SHA256 C:\path\to\<name>
```

Windows stages the same way (`<name>.part` in the destination directory, renamed only
after its own digest matches) and never overwrites: a name that already exists there
takes a numbered suffix. A decline, a disconnect mid-file, or a digest mismatch leaves
no published file.

### Measuring throughput

Two instruments, and they answer different questions.

```bash
cargo run -p udb-net --example bench_transfer -- --size 33554432 --chunk 65536 --runs 3
```

This is the real transfer engine over rustls on a loopback TCP socket with real files,
so it measures the engine: hashing, chunking, flow control, disk writes, verification.
Each run prints one line with `hash_ms`, `ttfb_ms`, `stream_ms`, `verify_ms`,
throughput, the time each side spent blocked on the other, the longest gap between two
chunks, process CPU milliseconds and the peak working set. `--stall-ms 200
--stall-every 4` inserts a slow consumer, which is how backpressure is shown to work
rather than asserted. It is repeatable enough to compare a change against a baseline
without a human in the loop; it is not a substitute for the apps, because it removes
the Android network path and the consent step.

For those, the apps are the instrument: the desktop writes `udb-transfer` lines into
`apps/desktop/…/tauri-dev.log` (`ev=stage` per phase, `ev=first_byte`, `ev=verified`,
`ev=ignored_chunk`), and the phone writes the same tag into `adb logcat`. The sender's
`ms=` includes the time it waited for the other side to answer, so a raw throughput
claim should come from `stream_ms`-equivalent numbers - the receiving side's own
`ev=verified ms=`, or the sender's first byte to last byte - never from a wall clock
that contains a person choosing a destination.

## Phase plan

- **Phase 0** — foundation (this): monorepo, protocol, identity, storage,
  networking skeleton + loopback proof, design tokens, both app shells build.
- **Phase 1** — device ecosystem: QR pairing + PAKE, mDNS discovery, connection
  states.
- **Phase 2** — file transfer engine over real sockets (LAN), folders,
  concurrency, pause/resume.
- **Phase 3** — clipboard. **Phase 4** — notifications. **Phase 5** — media.
  **Phase 6** — device interaction / shared folders. **Phase 7** — remote P2P +
  relay. **Phase 8** — hardening, installers, release.

## Conventions

- Rust: `cargo fmt` + `cargo clippy` clean. No `unwrap()` outside tests.
- Kotlin: official code style; Compose-only UI.
- Every protocol change updates `protocol/`, the Rust types, the Kotlin mirror,
  and the shared vectors together.
