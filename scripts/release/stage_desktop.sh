#!/usr/bin/env bash
# Stages the desktop engines into a package, under the folder and file names
# that package's loader looks for. There is one list of platforms
# (darwin-arm64, darwin-x64, linux-x64, linux-arm64, windows-x64) and one
# name per ecosystem for each:
#
#   platform       node              dotnet (runtimes/)        jvm (native/)
#   darwin-arm64   darwin-arm64      osx-arm64/native          darwin-arm64
#   darwin-x64     darwin-x64        osx-x64/native            darwin-x64
#   linux-x64      linux-x64         linux-x64/native          linux-x64
#   linux-arm64    linux-arm64       linux-arm64/native        linux-arm64
#   windows-x64    win32-x64         win-x64/native            windows-x64
#
# python (cipherbird/_native/) and ruby (lib/cipherbird/native/) use the names
# of the node column. rust has a crate per platform under engines/, and links
# statically on macOS and Linux: there it gets the static archives of the Go
# module, which are committed and attested, and the DLL on Windows.
#
# The Apple silicon macOS engine is the committed, attested one. The Intel
# macOS, Linux and Windows engines are the pinned, attested desktop engines of the run that
# bridge/bindings/cipherbird/desktop_engines.run names, checked against
# desktop_engines.sha256 (requires gh with access to the repository).
# With CIPHERBIRD_STAGE_HOST_ONLY=1 only the Apple silicon macOS engine is
# staged, which needs no network.
#
# Usage: scripts/release/stage_desktop.sh <node|dotnet|jvm|python|ruby|rust> <package-dir>
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCHEME="${1:?usage: stage_desktop.sh <node|dotnet|jvm|python|ruby|rust> <package-dir>}"
DEST="$(cd "${2:?usage: stage_desktop.sh <node|dotnet|jvm|python|ruby|rust> <package-dir>}" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

cp "$ROOT/bridge/bindings/cipherbird_dart/native/darwin-arm64/libcipherbird.dylib" "$WORK/libcipherbird-darwin-arm64.dylib"
PLATFORMS=(darwin-arm64)
if [[ "${CIPHERBIRD_STAGE_HOST_ONLY:-0}" != 1 ]]; then
    bash "$ROOT/scripts/release/desktop_engines.sh" stage "$WORK"
    PLATFORMS+=(darwin-x64 linux-x64 linux-arm64 windows-x64)
fi

source_of() {
    if [[ "$SCHEME" == rust && "$1" != windows-x64 ]]; then
        echo "$ROOT/bridge/bindings/go/cipherbird/libcipherbird_c_$(sed 's/-x64/_amd64/; s/-arm64/_arm64/' <<< "$1").a"
        return
    fi
    echo "$WORK/$(asset_of "$1")"
}

asset_of() {
    case "$1" in
        darwin-arm64) echo libcipherbird-darwin-arm64.dylib ;;
        darwin-x64) echo libcipherbird-darwin-x64.dylib ;;
        linux-x64) echo libcipherbird-linux-x64.so ;;
        linux-arm64) echo libcipherbird-linux-arm64.so ;;
        windows-x64) echo cipherbird-windows-x64.dll ;;
    esac
}

target_of() {
    local os="${1%-*}" arch="${1#*-}" ext
    case "$os" in darwin) ext=dylib ;; linux) ext=so ;; windows) ext=dll ;; esac
    case "$SCHEME" in
        node)
            [[ "$os" == windows ]] && os=win32
            echo "prebuilds/$os-$arch/libcipherbird.$ext" ;;
        dotnet)
            local rid="$os"
            [[ "$os" == darwin ]] && rid=osx
            [[ "$os" == windows ]] && rid=win
            if [[ "$os" == windows ]]; then
                echo "runtimes/$rid-$arch/native/cipherbird.dll"
            else
                echo "runtimes/$rid-$arch/native/libcipherbird.$ext"
            fi ;;
        jvm)
            echo "native/$os-$arch/libcipherbird.$ext" ;;
        python)
            [[ "$os" == windows ]] && os=win32
            echo "cipherbird/_native/$os-$arch/libcipherbird.$ext" ;;
        ruby)
            [[ "$os" == windows ]] && os=win32
            echo "lib/cipherbird/native/$os-$arch/libcipherbird.$ext" ;;
        rust)
            [[ "$os" == darwin ]] && os=macos
            if [[ "$os" == windows ]]; then
                echo "engines/$os-$arch/native/cipherbird.dll"
            else
                echo "engines/$os-$arch/native/libcipherbird_c.a"
            fi ;;
        *)
            echo "unknown scheme $SCHEME" >&2; exit 2 ;;
    esac
}

for platform in "${PLATFORMS[@]}"; do
    target="$(target_of "$platform")"
    mkdir -p "$DEST/$(dirname "$target")"
    cp "$(source_of "$platform")" "$DEST/$target"
    echo "staged    $target"
done
