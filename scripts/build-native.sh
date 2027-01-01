#!/usr/bin/env bash
set -euo pipefail

SDK_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [ -f "$SDK_ROOT/rust/Cargo.toml" ]; then
  RUST_ROOT="$SDK_ROOT/rust"
else
  RUST_ROOT="$(cd "$SDK_ROOT/../.." && pwd)"
fi

CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
RUSTUP_HOME_DIR="${RUSTUP_HOME:-$HOME/.rustup}"
MAP_FLAGS="--remap-path-prefix=${HOME}=/build --remap-path-prefix=${CARGO_HOME_DIR}=/cargo --remap-path-prefix=${RUSTUP_HOME_DIR}=/rustup --remap-path-prefix=${RUST_ROOT}=/src"
export RUSTFLAGS="${MAP_FLAGS} ${RUSTFLAGS:-}"

echo "1) Building ap2p-ffi (release, path-remapped) from ${RUST_ROOT}..."
cargo build --locked --release --manifest-path "$RUST_ROOT/Cargo.toml" -p ap2p-ffi

LIB_DYLIB="$RUST_ROOT/target/release/libap2p_ffi.dylib"
LIB_STATIC="$RUST_ROOT/target/release/libap2p_ffi.a"
if [ ! -f "$LIB_DYLIB" ] || [ ! -f "$LIB_STATIC" ]; then
  echo "FAIL: missing compiled ap2p-ffi libraries" >&2
  exit 1
fi

if command -v install_name_tool >/dev/null 2>&1; then
  install_name_tool -id "@rpath/libap2p_ffi.dylib" "$LIB_DYLIB"
fi

echo "2) Checking compiled native libraries for personal path leaks..."
python3 - "$LIB_DYLIB" "$LIB_STATIC" <<'PY'
import os, re, sys
from pathlib import Path
user_tok = os.path.basename(os.path.expanduser("~")).encode("utf-8")
for arg in sys.argv[1:]:
    p = Path(arg)
    data = p.read_bytes()
    for needle in [b"/" + b"home/", user_tok]:
        if needle and needle in data:
            raise SystemExit(f"FAIL: leaked {needle!r} inside {p}")
    for m in re.finditer(rb"/" + b"Users/[^\\x00\"'\\s]{0,80}", data):
        s = m.group(0)
        if not s.startswith(b"/" + b"Users/runner/"):
            raise SystemExit(f"FAIL: leaked personal path {s!r} inside {p}")
    for m in re.finditer(rb"/build/(?!\.)[^\x00\"'\s]{1,80}", data):
        s = m.group(0)
        if not re.match(rb"/build/[a-z0-9_]+-[a-z0-9_-]+/stage\d+-std/", s):
            raise SystemExit(f"FAIL: leaked unremapped /build/ path {s!r} inside {p}")
    print(f"OK: {p.name} ({len(data)} bytes, zero personal or /build/ paths)")
PY

TMPDIR="$(mktemp -d)"
cleanup () {
  rm -rf "$TMPDIR"
}
trap cleanup EXIT

echo "3) Extracting UniFFI Swift C headers and building XCFramework..."
mkdir -p "$TMPDIR/swift" "$TMPDIR/headers" "$SDK_ROOT/Artifacts"
(
  cd "$RUST_ROOT"
  cargo run --locked --release -p ap2p-ffi --bin uniffi-bindgen -- generate \
      --library "$LIB_DYLIB" \
      --language swift \
      --out-dir "$TMPDIR/swift"
)
cp "$TMPDIR/swift/ap2p_ffiFFI.h" "$TMPDIR/headers/ap2p_ffiFFI.h"
cp "$TMPDIR/swift/ap2p_ffiFFI.modulemap" "$TMPDIR/headers/module.modulemap"
rm -rf "$SDK_ROOT/Artifacts/ap2p_ffi.xcframework"
xcodebuild -create-xcframework \
  -library "$LIB_STATIC" \
  -headers "$TMPDIR/headers" \
  -output "$SDK_ROOT/Artifacts/ap2p_ffi.xcframework" >/dev/null
echo "OK: built Artifacts/ap2p_ffi.xcframework"
