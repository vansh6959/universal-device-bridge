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

## Rust workspace

```bash
cargo test --workspace          # proto + core + net (incl. TLS loopback)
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
