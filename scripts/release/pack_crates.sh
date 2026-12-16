#!/usr/bin/env bash
# Lays out the Rust crates as they are published, in a folder outside the
# repository: cipherbird and the five cipherbird-engine-<platform> crates with
# the engines staged under bridge/bindings/cipherbird-rust/engines/*/native/
# (scripts/release/stage_desktop.sh rust). Then packs them, builds each from
# its package, and fails if one is over the 10 MB crates.io takes.
#
# Usage: scripts/release/pack_crates.sh <new-dir>
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="${1:?usage: pack_crates.sh <new-dir>}"
[[ ! -e "$OUT" ]] || { echo "$OUT exists; name a new folder" >&2; exit 1; }
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
SRC="$ROOT/bridge/bindings/cipherbird-rust"
unset CIPHERBIRD_LIBRARY CIPHERBIRD_LIB_DIR

cp -R "$SRC"/Cargo.toml "$SRC"/Cargo.lock "$SRC"/build.rs "$SRC"/src "$SRC"/examples "$SRC"/README.md "$SRC"/CHANGELOG.md \
    "$ROOT/LICENSE" "$ROOT/NOTICE" "$OUT/"
for crate in "$SRC"/engines/*/; do
    name="$(basename "$crate")"
    mkdir -p "$OUT/engines/$name"
    cp -R "$crate"/Cargo.toml "$crate"/build.rs "$crate"/src "$crate"/README.md "$ROOT/LICENSE" "$ROOT/NOTICE" "$OUT/engines/$name/"
    [[ ! -d "$crate/native" ]] || cp -R "$crate/native" "$OUT/engines/$name/native"
done
printf '\n[workspace]\nmembers = ["engines/*"]\n' >> "$OUT/Cargo.toml"

cd "$OUT"
cargo package --workspace --quiet --target-dir "$OUT/target"
for crate in "$OUT"/target/package/*.crate; do
    size="$(wc -c < "$crate" | tr -d ' ')"
    [[ "$size" -le 10485760 ]] || { echo "$(basename "$crate") has $size bytes, over the limit of crates.io" >&2; exit 1; }
    echo "packed    $(basename "$crate") $size bytes"
done
