#!/usr/bin/env bash
# Builds and runs the Go harness against the engine CIPHERBIRD_LIBRARY names
# (default: the attested macOS arm64 engine committed with the Dart package).
#   bench/go/run.sh           full run into bench/results/raw/go.jsonl
#   bench/go/run.sh --quick   about 0.1 s per operation into bench/results/quick/go.jsonl
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
engine="${CIPHERBIRD_LIBRARY:-$root/bridge/bindings/cipherbird_dart/native/darwin-arm64/libcipherbird.dylib}"
[ -f "$engine" ] || { echo "bench/go: no engine at $engine" >&2; exit 1; }
engine="$(cd "$(dirname "$engine")" && pwd)/$(basename "$engine")"

mode=()
out="$root/bench/results/raw/go.jsonl"
if [ "${1:-}" = "--quick" ]; then
  mode=(-quick)
  out="$root/bench/results/quick/go.jsonl"
fi

# The binding links -lcipherbird_c and the engine's install name is
# @rpath/libcipherbird_c.dylib, so a link of that name points at the engine.
libdir="$here/build/engine"
mkdir -p "$libdir"
ln -sf "$engine" "$libdir/libcipherbird_c.dylib"

cd "$here"
CGO_ENABLED=1 \
CGO_LDFLAGS="-L$libdir -Wl,-rpath,$libdir" \
  go build -trimpath -tags cipherbird_shared -o build/bench-go .

export DYLD_LIBRARY_PATH="$libdir"
export CIPHERBIRD_LIBRARY="$engine"
exec ./build/bench-go ${mode[@]+"${mode[@]}"} -out "$out" -engine "$engine"
