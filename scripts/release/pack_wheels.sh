#!/usr/bin/env bash
# Builds one Python wheel per engine staged under
# bridge/bindings/cipherbird-python/cipherbird/_native/
# (scripts/release/stage_desktop.sh python). A wheel holds one engine and
# carries its platform tag, so pip picks the one for the machine. There is no
# source distribution: without an engine it would install and not import.
#
# Usage: scripts/release/pack_wheels.sh <out-dir>
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mkdir -p "${1:?usage: pack_wheels.sh <out-dir>}"
OUT="$(cd "$1" && pwd)"
SRC="$ROOT/bridge/bindings/cipherbird-python"
PYTHON="${PYTHON:-python3}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# The macOS engines are built for macOS 12 and later, the Linux ones on
# glibc 2.35 with no symbol newer than 2.34, which glibc_check.py verifies.
tag_of() {
    case "$1" in
        darwin-arm64) echo macosx_12_0_arm64 ;;
        darwin-x64) echo macosx_12_0_x86_64 ;;
        linux-x64) echo manylinux_2_34_x86_64 ;;
        linux-arm64) echo manylinux_2_34_aarch64 ;;
        win32-x64) echo win_amd64 ;;
        *) echo "no wheel platform for $1" >&2; return 1 ;;
    esac
}

packed=0
for engine in "$SRC"/cipherbird/_native/*/; do
    [[ -d "$engine" ]] || continue
    platform="$(basename "$engine")"
    tag="$(tag_of "$platform")"
    [[ "$platform" != linux-* ]] || "$PYTHON" "$ROOT/scripts/release/glibc_check.py" 2.34 "$engine/libcipherbird.so"
    tree="$WORK/$platform"
    mkdir -p "$tree/cipherbird/_native"
    cp "$SRC"/pyproject.toml "$SRC"/setup.py "$SRC"/README.md "$ROOT/LICENSE" "$ROOT/NOTICE" "$tree/"
    cp "$SRC"/cipherbird/*.py "$tree/cipherbird/"
    cp -R "${engine%/}" "$tree/cipherbird/_native/$platform"
    (cd "$tree" && CIPHERBIRD_WHEEL_PLATFORM="$tag" "$PYTHON" -m pip wheel . --quiet --no-deps --wheel-dir "$OUT")
    echo "packed    $platform as $tag"
    packed=$((packed + 1))
done
[[ "$packed" -gt 0 ]] || { echo "no engine is staged under $SRC/cipherbird/_native" >&2; exit 1; }
