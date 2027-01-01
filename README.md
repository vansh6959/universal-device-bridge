# Universal Device Bridge (UDB)

Connects a Windows PC and an Android phone over local Wi-Fi. Send files, share the
clipboard and see phone notifications on the PC, all over one encrypted connection.

> [!WARNING]
> This is an early version (0.1.0). Nobody has audited its security, and the pairing
> library it uses has not been audited either. See [SECURITY.md](./SECURITY.md).

## What works

- **Pairing.** Scan a QR code, then approve on both devices. After that, each device
  only trusts the other's stored certificate.
- **File transfer, both ways.** Pause, resume or cancel from either device. The
  receiver has to accept first, and a file only appears once its SHA-256 hash matches.
- **Transfer history**, and recovery of interrupted transfers after an app restart.
- **Clipboard text** between the two devices. It can be paused or turned off.
- **Notifications** from Android on Windows, with dismiss and reply. Known banking,
  payment, password and authenticator apps are left out. This filter is best effort.

## Not built yet

- Connecting over the internet. Both devices must be on the same network.
- Media control, shared folders and remote device control.

## Layout

```
universal-device-bridge/
├── apps/
│   ├── desktop/              # Windows app: Tauri 2, React, TypeScript
│   └── android/              # Android app: Kotlin, Jetpack Compose
├── crates/                   # Shared Rust code
│   ├── udb-proto/            # Messages and framing
│   ├── udb-core/             # Identity, pairing records, storage
│   ├── udb-net/              # Connections, transfers, clipboard, notifications
│   ├── udb-pair/             # SPAKE2+ pairing
│   ├── udb-pair-vectors/     # RFC 9383 test vectors
│   ├── udb-secret-store/     # Protects secrets on disk
│   └── udb-ffi/              # Lets the Android app use the Rust pairing code
├── protocol/                 # Message schemas and test vectors shared by both apps
├── design/                   # Shared design tokens
└── docs/                     # Decision records and design specs
```

## Build it

You need:

- **Windows app:** Rust (MSVC), Visual Studio C++ Build Tools, WebView2, Node 20+
- **Android app:** JDK 17+ and the Android SDK. The app needs Android 7.0 or newer.

```bash
# Windows app
cd apps/desktop
npm install
npm run tauri dev
```

```bash
# Android app
cd apps/android
./gradlew assembleDebug
```

Install commands for the tools are in [DEVELOPMENT.md](./DEVELOPMENT.md).

## Tests

```bash
cargo test --workspace                            # Rust
cd apps/android && ./gradlew testDebugUnitTest    # Android
```

## More

- [ARCHITECTURE.md](./ARCHITECTURE.md): how the parts fit together
- [PROTOCOL.md](./PROTOCOL.md): what is sent between the devices
- [SECURITY.md](./SECURITY.md): what is protected, and what is not

## License

[MIT](./LICENSE)
