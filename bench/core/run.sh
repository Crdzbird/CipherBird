#!/usr/bin/env bash
# Builds the core harness (CMake, Release) and runs it.
#
#   bench/core/run.sh            full run into bench/results/raw/core.jsonl
#   bench/core/run.sh --quick    about 0.1 s per operation into bench/results/quick/core.jsonl
#
# OpenSSL 3.5 is found through pkg-config: OPENSSL_PREFIX (default
# `brew --prefix openssl@3`) goes first in PKG_CONFIG_PATH, because a newer
# Homebrew openssl may otherwise answer for libcrypto. Set
# CIPHERBIRD_DEPS_ROOT to build against prebuilt static dependencies instead,
# as the top-level CMakeLists.txt allows.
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

cmake_args=(-S "$here" -B "$here/build" -DCMAKE_BUILD_TYPE=Release)
if command -v ninja > /dev/null; then cmake_args+=(-G Ninja); fi
if [[ -n "${CIPHERBIRD_DEPS_ROOT:-}" ]]; then
    cmake_args+=("-DCIPHERBIRD_DEPS_ROOT=$CIPHERBIRD_DEPS_ROOT")
else
    openssl_prefix="${OPENSSL_PREFIX:-$(brew --prefix openssl@3)}"
    export PKG_CONFIG_PATH="$openssl_prefix/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
fi
if [[ -n "${BLST_VERSION:-}" ]]; then cmake_args+=("-DBENCH_BLST_VERSION=$BLST_VERSION"); fi

cmake "${cmake_args[@]}" > /dev/null
cmake --build "$here/build" --target bench_core

out_dir="$root/bench/results/$mode"
mkdir -p "$out_dir"
flags=()
if [[ "$mode" == quick ]]; then flags+=(--quick); fi
"$here/build/bench_core" ${flags[@]+"${flags[@]}"} --out "$out_dir/core.jsonl"
echo "wrote $out_dir/core.jsonl"
