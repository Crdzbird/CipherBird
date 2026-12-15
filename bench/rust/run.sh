#!/usr/bin/env bash
# Builds (release) and runs the Rust harness against the engine
# CIPHERBIRD_LIBRARY names (default: the attested macOS arm64 engine
# committed with the Dart package).
#   bench/rust/run.sh           full run into bench/results/raw/rust.jsonl
#   bench/rust/run.sh --quick   about 0.1 s per operation into bench/results/quick/rust.jsonl
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
engine="${CIPHERBIRD_LIBRARY:-$root/bridge/bindings/cipherbird_dart/native/darwin-arm64/libcipherbird.dylib}"
[ -f "$engine" ] || { echo "bench/rust: no engine at $engine" >&2; exit 1; }
engine="$(cd "$(dirname "$engine")" && pwd)/$(basename "$engine")"

mode=()
out="$root/bench/results/raw/rust.jsonl"
if [ "${1:-}" = "--quick" ]; then
  mode=(--quick)
  out="$root/bench/results/quick/rust.jsonl"
fi

# The engine's install name is @rpath/libcipherbird_c.dylib, so the binding's
# build.rs links a file of that name from CIPHERBIRD_LIB_DIR and records the
# directory as an rpath.
libdir="$here/target/engine"
mkdir -p "$libdir"
ln -sf "$engine" "$libdir/libcipherbird_c.dylib"

cd "$here"
CIPHERBIRD_LIB_DIR="$libdir" cargo build --release --locked
exec ./target/release/bench-rust ${mode[@]+"${mode[@]}"} --out "$out" --engine "$engine"
