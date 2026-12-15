#!/usr/bin/env bash
# Builds the c-abi harness (CMake, Release) and runs it against the engine
# CIPHERBIRD_LIBRARY names (default: the attested macOS arm64 engine of the
# Dart package).
#
#   bench/c-abi/run.sh            full run into bench/results/raw/c-abi.jsonl
#   bench/c-abi/run.sh --quick    about 0.1 s per operation into bench/results/quick/c-abi.jsonl
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
mode=raw
for arg in "$@"; do
    case "$arg" in
        --quick) mode=quick ;;
        *) echo "unknown argument: $arg" >&2; exit 2 ;;
    esac
done

export CIPHERBIRD_LIBRARY="${CIPHERBIRD_LIBRARY:-$root/bridge/bindings/cipherbird_dart/native/darwin-arm64/libcipherbird.dylib}"
if [[ ! -f "$CIPHERBIRD_LIBRARY" ]]; then
    echo "no engine at $CIPHERBIRD_LIBRARY" >&2
    exit 1
fi

cmake_args=(-S "$here" -B "$here/build" -DCMAKE_BUILD_TYPE=Release)
if command -v ninja > /dev/null; then cmake_args+=(-G Ninja); fi
cmake "${cmake_args[@]}" > /dev/null
cmake --build "$here/build" --target bench_c_abi

out_dir="$root/bench/results/$mode"
mkdir -p "$out_dir"
flags=()
if [[ "$mode" == quick ]]; then flags+=(--quick); fi
"$here/build/bench_c_abi" ${flags[@]+"${flags[@]}"} --out "$out_dir/c-abi.jsonl"
echo "wrote $out_dir/c-abi.jsonl"
