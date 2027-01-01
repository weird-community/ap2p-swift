#!/usr/bin/env bash
set -euo pipefail

HOST_ONLY=0
ZIP_OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --host-only) HOST_ONLY=1; shift ;;
    --zip) ZIP_OUT="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: $0 [--host-only] [--zip <output.zip>]"
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

SDK_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [ -f "$SDK_ROOT/rust/Cargo.toml" ]; then
  RUST_ROOT="$SDK_ROOT/rust"
else
  RUST_ROOT="$(cd "$SDK_ROOT/../.." && pwd)"
fi

CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
RUSTUP_HOME_DIR="${RUSTUP_HOME:-$HOME/.rustup}"
MAP_FLAGS="--remap-path-prefix=${HOME}=/build --remap-path-prefix=${CARGO_HOME_DIR}=/cargo --remap-path-prefix=${RUSTUP_HOME_DIR}=/rustup --remap-path-prefix=${RUST_ROOT}=/src --cfg curve25519_dalek_backend=\"serial\""
export RUSTFLAGS="${MAP_FLAGS} ${RUSTFLAGS:-}"
IOS_MIN="${IPHONEOS_DEPLOYMENT_TARGET:-17.0}"
IOSSIM_MIN="${IPHONESIMULATOR_DEPLOYMENT_TARGET:-17.0}"

check_leaks () {
  python3 - "$@" <<'PY'
import os, re, sys
from pathlib import Path
user_tok = os.path.basename(os.path.expanduser("~")).encode("utf-8")
for arg in sys.argv[1:]:
    p = Path(arg)
    data = p.read_bytes()
    for needle in [b"/" + b"home/", user_tok]:
        if needle and needle in data:
            raise SystemExit(f"FAIL: leaked {needle!r} inside {p}")
    for m in re.finditer(rb"/" + rb"Users/[^\x00\"'\s]{0,80}", data):
        s = m.group(0)
        if not s.startswith(b"/" + b"Users/runner/"):
            raise SystemExit(f"FAIL: leaked personal path {s!r} inside {p}")
    for m in re.finditer(rb"/build/(?!\.)[^\x00\"'\s]{1,80}", data):
        s = m.group(0)
        if not re.match(rb"/build/[a-z0-9_]+-[a-z0-9_-]+/stage\d+-std/", s):
            raise SystemExit(f"FAIL: leaked unremapped /build/ path {s!r} inside {p}")
    print(f"OK: {p} ({len(data)} bytes, zero personal or /build/ paths)")
PY
}

echo "1) Building host ap2p-ffi (release, path-remapped) from ${RUST_ROOT}..."
cargo build --locked --release --manifest-path "$RUST_ROOT/Cargo.toml" -p ap2p-ffi

LIB_DYLIB="$RUST_ROOT/target/release/libap2p_ffi.dylib"
LIB_STATIC="$RUST_ROOT/target/release/libap2p_ffi.a"
if [ ! -f "$LIB_DYLIB" ] || [ ! -f "$LIB_STATIC" ]; then
  echo "FAIL: missing compiled host ap2p-ffi libraries" >&2
  exit 1
fi
if command -v install_name_tool >/dev/null 2>&1; then
  install_name_tool -id "@rpath/libap2p_ffi.dylib" "$LIB_DYLIB"
fi

WORK_TMP="$(mktemp -d)"
cleanup () {
  rm -rf "$WORK_TMP"
}
trap cleanup EXIT

mkdir -p "$WORK_TMP/swift" "$WORK_TMP/headers" "$SDK_ROOT/Artifacts"
echo "2) Extracting UniFFI Swift C headers..."
(
  cd "$RUST_ROOT"
  cargo run --locked --release -p ap2p-ffi --bin uniffi-bindgen -- generate \
      --library "$LIB_DYLIB" \
      --language swift \
      --no-format \
      --out-dir "$WORK_TMP/swift"
)
cp "$WORK_TMP/swift/ap2p_ffiFFI.h" "$WORK_TMP/headers/ap2p_ffiFFI.h"
cp "$WORK_TMP/swift/ap2p_ffiFFI.modulemap" "$WORK_TMP/headers/module.modulemap"

HAS_IOS_SDK=0
if [ "$HOST_ONLY" -eq 0 ] && command -v xcrun >/dev/null 2>&1; then
  if xcrun --sdk iphoneos --show-sdk-path >/dev/null 2>&1 && xcrun --sdk iphonesimulator --show-sdk-path >/dev/null 2>&1; then
    HAS_IOS_SDK=1
  fi
fi

LEAK_CHECK_FILES=("$LIB_DYLIB" "$LIB_STATIC")
XC_ARGS=()

if [ "$HAS_IOS_SDK" -eq 1 ]; then
  echo "3) Building universal macOS (arm64 + x86_64), iOS (arm64), and iOS Simulator (arm64 + x86_64)..."
  REQUIRED_TARGETS=(aarch64-apple-darwin x86_64-apple-darwin aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios)
  INSTALLED="$(rustup target list --installed)"
  for t in "${REQUIRED_TARGETS[@]}"; do
    if ! printf '%s\n' "$INSTALLED" | grep -qx "$t"; then
      echo "FAIL: Rust target '$t' is not installed. Run: rustup target add ${REQUIRED_TARGETS[*]}" >&2
      exit 1
    fi
    echo "   - Building $t..."
    case "$t" in
      *-apple-darwin)
        cargo build --locked --release --manifest-path "$RUST_ROOT/Cargo.toml" -p ap2p-ffi --target "$t"
        ;;
      aarch64-apple-ios)
        IPHONEOS_DEPLOYMENT_TARGET="$IOS_MIN" cargo build --locked --release --manifest-path "$RUST_ROOT/Cargo.toml" -p ap2p-ffi --target "$t"
        ;;
      aarch64-apple-ios-sim|x86_64-apple-ios)
        IPHONESIMULATOR_DEPLOYMENT_TARGET="$IOSSIM_MIN" cargo build --locked --release --manifest-path "$RUST_ROOT/Cargo.toml" -p ap2p-ffi --target "$t"
        ;;
    esac
  done

  mkdir -p "$WORK_TMP/macos" "$WORK_TMP/ios-arm64" "$WORK_TMP/ios-sim"
  lipo -create \
    "$RUST_ROOT/target/aarch64-apple-darwin/release/libap2p_ffi.a" \
    "$RUST_ROOT/target/x86_64-apple-darwin/release/libap2p_ffi.a" \
    -output "$WORK_TMP/macos/libap2p_ffi.a"
  cp "$RUST_ROOT/target/aarch64-apple-ios/release/libap2p_ffi.a" "$WORK_TMP/ios-arm64/libap2p_ffi.a"
  lipo -create \
    "$RUST_ROOT/target/aarch64-apple-ios-sim/release/libap2p_ffi.a" \
    "$RUST_ROOT/target/x86_64-apple-ios/release/libap2p_ffi.a" \
    -output "$WORK_TMP/ios-sim/libap2p_ffi.a"

  LEAK_CHECK_FILES=(
    "$LIB_DYLIB"
    "$WORK_TMP/macos/libap2p_ffi.a"
    "$WORK_TMP/ios-arm64/libap2p_ffi.a"
    "$WORK_TMP/ios-sim/libap2p_ffi.a"
  )
  XC_ARGS=(
    -library "$WORK_TMP/macos/libap2p_ffi.a" -headers "$WORK_TMP/headers"
    -library "$WORK_TMP/ios-arm64/libap2p_ffi.a" -headers "$WORK_TMP/headers"
    -library "$WORK_TMP/ios-sim/libap2p_ffi.a" -headers "$WORK_TMP/headers"
  )
else
  echo "3) Building host-only macOS XCFramework..."
  XC_ARGS=(-library "$LIB_STATIC" -headers "$WORK_TMP/headers")
fi

echo "4) Checking compiled native libraries for personal or /build/ path leaks..."
check_leaks "${LEAK_CHECK_FILES[@]}"

echo "5) Creating Artifacts/ap2p_ffi.xcframework..."
rm -rf "$SDK_ROOT/Artifacts/ap2p_ffi.xcframework"
xcodebuild -create-xcframework \
  "${XC_ARGS[@]}" \
  -output "$SDK_ROOT/Artifacts/ap2p_ffi.xcframework" >/dev/null
echo "OK: built Artifacts/ap2p_ffi.xcframework"

if [ -n "$ZIP_OUT" ]; then
  mkdir -p "$(dirname "$ZIP_OUT")"
  rm -f "$ZIP_OUT"
  ditto -c -k --sequesterRsrc --keepParent "$SDK_ROOT/Artifacts/ap2p_ffi.xcframework" "$ZIP_OUT"
  echo "OK: wrote $ZIP_OUT"
  swift package compute-checksum "$ZIP_OUT"
fi
