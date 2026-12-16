#!/usr/bin/env bash
# Packs the Rust crates with whatever engines are staged under
# bridge/bindings/cipherbird-rust/engines/*/native/, adds cipherbird to a new
# program from the packed crates alone, and runs it and the crate's examples
# with no CIPHERBIRD_LIBRARY. The program then runs from another folder: alone
# on macOS and Linux, next to cipherbird.dll on Windows.
#
# Usage: scripts/ci/rust_package_test.sh [target triple]
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="$(cat "$ROOT/VERSION")"
TARGET="${1:-$(rustc -vV | sed -n 's/^host: //p')}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
unset CIPHERBIRD_LIBRARY CIPHERBIRD_LIB_DIR DYLD_LIBRARY_PATH LD_LIBRARY_PATH
if command -v cygpath > /dev/null 2>&1; then WORK="$(cygpath -m "$WORK")"; fi
bash "$ROOT/scripts/release/pack_crates.sh" "$WORK/packed"
mkdir -p "$WORK/crates" "$WORK/app/src"
for crate in "$WORK"/packed/target/package/*.crate; do (cd "$WORK/crates" && tar -xzf - < "$crate"); done

cat > "$WORK/app/Cargo.toml" <<TOML
[package]
name = "app"
version = "0.1.0"
edition = "2021"

[dependencies]
cipherbird = "=$VERSION"

[patch.crates-io]
TOML
for crate in "$WORK"/crates/*/; do
    name="$(basename "$crate")"
    echo "${name%-"$VERSION"} = { path = \"${crate%/}\" }" >> "$WORK/app/Cargo.toml"
done
cat > "$WORK/app/src/main.rs" <<'RS'
fn main() {
    cipherbird::init();
    let digest = cipherbird::sha256(b"abc").unwrap();
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    println!("{hex}");
}
RS
cd "$WORK/app"
export CARGO_TARGET_DIR="$WORK/target"
cargo build --quiet --release --target "$TARGET"
mkdir "$WORK/shipped"
built="$WORK/target/$TARGET/release"
exe=app
if [[ "$TARGET" == *windows* ]]; then
    exe=app.exe
    cp "$(find "$built/build" -name cipherbird.dll | head -1)" "$WORK/shipped/"
fi
cp "$built/$exe" "$WORK/shipped/"
got="$(cd "$WORK/shipped" && "./$exe" | tr -d '\r')"
[[ "$got" == ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad ]] || { echo "the program printed '$got'" >&2; exit 1; }

cd "$WORK/crates/cipherbird-$VERSION"
sed -n '/^\[patch/,$p' "$WORK/app/Cargo.toml" | grep -v '^cipherbird = ' >> Cargo.toml
for example in smoke recipe quickstart; do
    cargo run --quiet --target "$TARGET" --example "$example" > "$WORK/$example.txt"
done
tail -1 "$WORK/smoke.txt"
tail -1 "$WORK/recipe.txt"
echo "the crates build for $TARGET and the program runs on its own"
