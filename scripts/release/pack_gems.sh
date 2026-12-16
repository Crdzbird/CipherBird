#!/usr/bin/env bash
# Builds one gem per engine staged under
# bridge/bindings/cipherbird-ruby/lib/cipherbird/native/
# (scripts/release/stage_desktop.sh ruby). A gem holds one engine and names
# its platform, so RubyGems and Bundler pick the one for the machine. There is
# no gem for the generic ruby platform: without an engine it would install and
# not load.
#
# Usage: scripts/release/pack_gems.sh <out-dir>
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mkdir -p "${1:?usage: pack_gems.sh <out-dir>}"
OUT="$(cd "$1" && pwd)"
SRC="$ROOT/bridge/bindings/cipherbird-ruby"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

platform_of() {
    case "$1" in
        darwin-arm64) echo arm64-darwin ;;
        darwin-x64) echo x86_64-darwin ;;
        linux-x64) echo x86_64-linux-gnu ;;
        linux-arm64) echo aarch64-linux-gnu ;;
        win32-x64) echo x64-mingw-ucrt ;;
        *) echo "no gem platform for $1" >&2; return 1 ;;
    esac
}

version="$(cat "$ROOT/VERSION")"
packed=0
for engine in "$SRC"/lib/cipherbird/native/*/; do
    [[ -d "$engine" ]] || continue
    folder="$(basename "$engine")"
    platform="$(platform_of "$folder")"
    tree="$WORK/$folder"
    mkdir -p "$tree/lib/cipherbird/native"
    cp "$SRC"/cipherbird.gemspec "$SRC"/README.md "$SRC"/CHANGELOG.md "$ROOT/LICENSE" "$ROOT/NOTICE" "$tree/"
    cp "$SRC"/lib/cipherbird.rb "$tree/lib/"
    cp "$SRC"/lib/cipherbird/*.rb "$tree/lib/cipherbird/"
    cp -R "${engine%/}" "$tree/lib/cipherbird/native/$folder"
    (cd "$tree" && CIPHERBIRD_GEM_PLATFORM="$platform" gem build --silent --strict cipherbird.gemspec)
    mv "$tree/cipherbird-$version-$platform.gem" "$OUT/"
    echo "packed    cipherbird-$version-$platform.gem"
    packed=$((packed + 1))
done
[[ "$packed" -gt 0 ]] || { echo "no engine is staged under $SRC/lib/cipherbird/native" >&2; exit 1; }
