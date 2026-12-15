#!/bin/sh
# Runs the Dart benchmark suite and writes its bench/README.md records.
#   run.sh           full run into bench/results/raw/dart.jsonl
#   run.sh --quick   about 0.1 s per operation into bench/results/quick/dart.jsonl
# The engine is CIPHERBIRD_LIBRARY when set, else the package's bundled
# native/darwin-arm64/libcipherbird.dylib. The comparison table goes to
# stdout, progress to stderr.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../../.." && pwd)

mode=raw
quick=
if [ "${1:-}" = "--quick" ]; then
  mode=quick
  quick=--quick
fi

engine=${CIPHERBIRD_LIBRARY:-$here/../native/darwin-arm64/libcipherbird.dylib}
if [ ! -f "$engine" ]; then
  echo "run.sh: no engine at $engine; set CIPHERBIRD_LIBRARY" >&2
  exit 1
fi
engine=$(cd "$(dirname "$engine")" && pwd)/$(basename "$engine")

out="$root/bench/results/$mode/dart.jsonl"
mkdir -p "$(dirname "$out")"

cd "$here"
dart pub get --enforce-lockfile >&2
CIPHERBIRD_LIBRARY="$engine" dart run bench.dart $quick --emit-jsonl "$out"
