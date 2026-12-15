#!/usr/bin/env bash
# Installs the Node.js harness's pinned dependencies and runs it.
#   bench/node/run.sh           full run into bench/results/raw/node.jsonl
#   bench/node/run.sh --quick   about 0.1 s per operation into bench/results/quick/node.jsonl
# CIPHERBIRD_LIBRARY defaults to the attested engine committed with the Dart package.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
export CIPHERBIRD_LIBRARY="${CIPHERBIRD_LIBRARY:-$root/bridge/bindings/cipherbird_dart/native/darwin-arm64/libcipherbird.dylib}"
mode=raw
flags=()
if [[ "${1:-}" == "--quick" ]]; then
  mode=quick
  flags=(--quick)
fi
mkdir -p "$root/bench/results/$mode"
cd "$here"
npm ci --no-audit --no-fund --loglevel=error
node bench.js ${flags[@]+"${flags[@]}"} "$root/bench/results/$mode/node.jsonl"
