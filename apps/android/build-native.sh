#!/bin/sh
# Regenerate the native pairing library for the Android app, plus a host build of
# the same crate for the JVM unit test.
#
#   sh apps/android/build-native.sh
#
# Run from Git Bash on Windows or any POSIX shell. Requirements: rustup with the
# x86_64-linux-android and aarch64-linux-android targets, cargo-ndk, and an
# Android NDK r26+ under the SDK (NDK_HOME / ANDROID_HOME / ANDROID_NDK_HOME).
#
# Output:
#   apps/android/app/src/main/jniLibs/x86_64/libudb_ffi.so      (emulator)
#   apps/android/app/src/main/jniLibs/arm64-v8a/libudb_ffi.so   (real devices)
#   apps/android/app/build/native-host/udb_ffi.*                (NativePairTest)
#
# The jniLibs files are committed on purpose, so `./gradlew assembleDebug` needs
# no Rust toolchain. Re-run this script whenever crates/udb-ffi or crates/udb-pair
# changes, and check the new .so in with it.
set -eu

cd "$(dirname "$0")/../.."
ABI_DIR="apps/android/app/src/main/jniLibs"
HOST_DIR="apps/android/app/build/native-host"

# --- NDK ------------------------------------------------------------------
# cargo-ndk finds the NDK itself (NDK_HOME / ANDROID_NDK_HOME / ANDROID_HOME / the
# Windows SDK registry keys), so nothing is parsed from local.properties here.
# Verified with NDK r27.0.12077973, whose clang 18.0.1 links both ABIs:
#   sdkmanager --install "ndk;27.0.12077973"
NDK_ARGS=""
if [ -n "${NDK_HOME:-}" ]; then
  NDK_ARGS="--ndk-path $NDK_HOME"
elif [ -n "${ANDROID_NDK_HOME:-}" ]; then
  NDK_ARGS="--ndk-path $ANDROID_NDK_HOME"
fi
echo "cargo-ndk: $(cargo ndk --version)"

# --- rustup targets -------------------------------------------------------
for t in x86_64-linux-android aarch64-linux-android; do
  rustup target list --installed | grep -qx "$t" || rustup target add "$t"
done

# --- the Android .so files ------------------------------------------------
# Android 15+ on 16 KB page sizes rejects (or warns about) libraries whose ELF
# segments are only 4 KB aligned; the emulator flags libudb_ffi.so without this.
# Rust's link args do not inherit the NDK's default, so ask for it explicitly.
export RUSTFLAGS="${RUSTFLAGS:-} -C link-arg=-Wl,-z,max-page-size=16384"
cargo ndk $NDK_ARGS \
  -t x86_64-linux-android \
  -t aarch64-linux-android \
  -o "$ABI_DIR" \
  build -p udb-ffi --release

# --- host build, for the plain-JVM unit test ------------------------------
# Same source, same JSON contract: NativePairTest loads this when Android's
# System.loadLibrary cannot find a .so.
cargo build -p udb-ffi --release
mkdir -p "$HOST_DIR"
rm -f "$HOST_DIR"/*
found=""
# Only the host-target directory (`target/release`), never `target/<triple>/`,
# which holds the Android cross-builds a JVM cannot load.
for cand in udb_ffi.dll libudb_ffi.so libudb_ffi.dylib; do
  if [ -f "target/release/$cand" ]; then
    cp "target/release/$cand" "$HOST_DIR/"
    found="yes"
  fi
done
[ -n "$found" ] || { echo "host cdylib not found under target/release" >&2; exit 1; }

echo
echo "built:"
ls -l "$ABI_DIR"/x86_64/libudb_ffi.so "$ABI_DIR"/arm64-v8a/libudb_ffi.so
ls -l "$HOST_DIR"
