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
`transfer_pause`, `transfer_paused`, `transfer_pause_ok`, `transfer_resume`,
`transfer_signal_dropped`,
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
`ev=declined`, `ev=refused`, `ev=verified`, `ev=cancelled` or `ev=failed`. A
cancellation is reported as `cancelled`, not as a failure: the reason that names a
stop is a stop, on both platforms and in both roles. `ev=verified` carries
the digest the device computed itself and the milliseconds it spent receiving.
When Android is the sender it prints `ev=sending` with the name and the length it
measured while hashing, then `ev=verified`, `ev=peer_declined`, `ev=failed_send`,
`ev=cancelled_send`, `ev=cancelled`, or `ev=ignored_reply` when the answer on the wire
names a different stream than the one it is waiting on.
Both roles also print the pause conversation: `ev=paused epoch=… offset=…` when this
side confirms a boundary it can prove, `ev=resumed epoch=… offset=… window=…` when it
grants the next epoch, `ev=boundary_mismatch sent=… confirmed=…` when the two ends
disagree, `ev=stale_control` for a frame from an epoch this transfer left, and
`ev=wish wish=…` for a button press as the engine sees it.
Windows prints the outcome in the transfer card and in the command's return value,
and prints the same `ev=paused` / `ev=resumed` / `ev=boundary_mismatch` tags with its
own proved offset.
Both transfer cards say which way the file is going.

To reproduce an acceptance run: start the desktop with `npm run tauri dev`, install
the debug APK, tap Connect on the paired device, then Send file on the desktop and
Accept on Android. Verify the received file with the OS rather than the app:

```bash
adb shell run-as app.udb.android sha256sum files/received/<name>
```

Files land in `files/received/` (app-private, mode `0600`, no storage permission).
A declined transfer creates nothing there. An interrupted one leaves a published file
never: only a `<name>.part` this device can still prove survives, and it survives in
this process, for a resume the user chooses before M5 exists.

For the other direction, tap Send file on the paired device card in the Android app,
pick the document with the system picker, then Accept in the Windows transfer card and
name the destination in the native save dialog. Verify on Windows with the OS:

```powershell
Get-FileHash -Algorithm SHA256 C:\path\to\<name>
```

Windows stages the same way (`<name>.part` in the destination directory, renamed only
after its own digest matches) and never overwrites: a name that already exists there
takes a numbered suffix. A decline, a disconnect mid-file, or a digest mismatch leaves
no published file, and no `.part` is kept unless a pause was confirmed - a staged file
this device cannot prove is deleted rather than left to be trusted later.

### Reproducing a pause, a resume and a cancel

The controls appear on the transfer card in both apps once the other side has named an
epoch in its acceptance (a peer from M3 shows no Pause button, by design). The order that
proves the rules, on either direction:

1. Start a transfer large enough to still be moving when you press - 32 MiB works,
   100 MiB is less timing-sensitive on an emulator.
2. Press **Pause** on either side. Both cards must show `paused`, and both must show the
   *same* offset: the sender's is what it framed, the receiver's is what it wrote, and a
   pause only completes when those agree. If they do not, the transfer fails with
   `ev=boundary_mismatch` - it does not resume from a guess.
3. Leave it parked for at least five seconds. The byte count must not move, the two apps
   must still answer each other's heartbeats, and the session must stay `Connected`.
4. Press **Resume** on either side. The transfer continues from the receiver's offset with
   a new epoch number in both logs, and finishes with the digest an uninterrupted run
   would have produced. Pressing Resume is what re-proves both ends: the receiver hashes
   its staged prefix, the sender re-hashes its whole source, so editing the source file
   while parked makes the resume refuse and a new transfer is required.
5. Press **Cancel** - from either side, mid-stream or while paused. Nothing is published,
   the staged file is gone from both devices, the session survives, and a fresh transfer
   afterwards works normally. A file that has already been verified and published is
   reported as delivered, never as cancelled.

If the session dies while a transfer is parked, both cards say `interrupted` (not
`paused`). The device that holds provable bytes keeps them for this run and offers a
deliberate resume after reconnecting; the other end must send the file again with a
resume claim, which is checked against that proof. Neither app recovers a transfer after
its process restarts - that is M5, and no documentation here should be read as claiming
otherwise.

### Measuring throughput

Two instruments, and they answer different questions.

```bash
cargo run -p udb-net --example bench_transfer -- --size 33554432 --chunk 65536 --runs 3
cargo run -p udb-net --example bench_transfer -- --size 33554432 --hold-ms 10000
```

This is the real transfer engine over rustls on a loopback TCP socket with real files,
so it measures the engine: hashing, chunking, flow control, disk writes, verification.
Each run prints one line with `hash_ms`, `ttfb_ms`, `stream_ms`, `verify_ms`,
throughput, the time each side spent blocked on the other, the longest gap between two
chunks, process CPU milliseconds and the peak working set. `--stall-ms 200
--stall-every 4` inserts a slow consumer, which is how backpressure is shown to work
rather than asserted.

`--hold-ms` presses pause once the sender has framed `--pause-at-bytes` (8 MiB by
default), keeps it parked that long, then resumes and finishes. The run then also
reports `offset_at_pause`, `epoch_at_pause`, `held_ms`, `hold_cpu_ms`,
`hold_ws_delta_kb`, `ticks_during_hold`, `resumed_at_offset` and `epoch_after_resume` -
which is how "a paused transfer costs no CPU, moves no bytes and comes back at the
offset the receiver proved" is a measurement rather than a claim. `mb_per_s` is the
rate including the hold; `mb_per_s_moving` subtracts the hold, because a pause is a stop
and not a slowdown. Each run also deletes its destination directory as it finishes, and
fails loudly if a handle is still open on it, so a leak is a build error rather than a
file left behind. It is repeatable enough to compare a change against a baseline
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
