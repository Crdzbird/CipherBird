#!/usr/bin/env bash
# Compares cipherbird_keccak256 with js-sha3 for every length from 0 to 512.
# Builds only the sources behind that function, which need a C++20 compiler
# and libsodium, so it runs on any machine. Needs node and npm too.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# GNU ld links a static libsodium into a shared object only with -Bsymbolic.
link=(-shared -fPIC)
if [[ "$(uname -s)" == Linux ]]; then link+=(-Wl,-Bsymbolic); fi
read -r -a sodium <<< "$(pkg-config --cflags --libs libsodium)"
"${CXX:-c++}" -std=c++20 -O2 "${link[@]}" -DCIPHERBIRD_HAS_SODIUM_CRYPTO=1 \
    -I"$root/include" -I"$root/bridge" -I"$root/bridge/src" \
    "$root"/bridge/src/{common,helpers,status,evm,p256,fips}.cpp \
    "${sodium[@]}" -o "$work/libcipherbird_keccak.so"

(cd "$work" && npm init -y > /dev/null && npm install --no-audit --no-fund --silent js-sha3@0.9.3 koffi@3.5.0)
NODE_PATH="$work/node_modules" node "$root/scripts/keccak_cross_check.mjs" "$work/libcipherbird_keccak.so"
