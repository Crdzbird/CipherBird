#!/usr/bin/env bash
# The core engines (every family but steganography and media entropy),
# staged under their release asset names. They come from the same Engines
# run as the pinned desktop engines (bridge/bindings/cipherbird/
# desktop_engines.run) and no package embeds them, so the gate is the build
# provenance attestation: a file without one from this repository is refused.
#
#   core_engines.sh stage <dir>
#
# Requires gh with access to the repository.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REPO="${GITHUB_REPOSITORY:-Crdzbird/CipherBird}"
RUNFILE="$ROOT/bridge/bindings/cipherbird/desktop_engines.run"
ARTIFACTS=(core-apple core-darwin-x64 core-android core-web core-linux-x64 core-linux-arm64 core-windows-x64)
ASSETS=(CipherBird-core-ios-arm64 CipherBird-core-ios-arm64-simulator CipherBird-core-macos-arm64
        libcipherbird-core-darwin-arm64.dylib libcipherbird-core-darwin-x64.dylib
        libcipherbird-core-android-arm64-v8a.so libcipherbird-core-android-x86_64.so
        cipherbird-core-web.zip
        libcipherbird-core-linux-x64.so libcipherbird-core-linux-arm64.so
        cipherbird-core-windows-x64.dll)

die() { echo "ERROR: $*" >&2; exit 1; }

[[ "${1:-}" == "stage" && -n "${2:-}" ]] || die "usage: core_engines.sh stage <dir>"
dir="$2"
[[ -f "$RUNFILE" ]] || die "no pinned Engines run: run desktop_engines.sh pin <run-id>"
run="$(tr -d '[:space:]' < "$RUNFILE")"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$dir"
for artifact in "${ARTIFACTS[@]}"; do
    gh run download "$run" --repo "$REPO" --name "$artifact" --dir "$work" \
        || die "run $run has no artifact $artifact (expired, or built before the core profile)"
done
for asset in "${ASSETS[@]}"; do
    [[ -f "$work/$asset" ]] || die "run $run built no $asset"
    cp "$work/$asset" "$dir/$asset"
    gh attestation verify "$dir/$asset" --repo "$REPO" > /dev/null \
        || die "$asset from run $run carries no attestation from $REPO"
    echo "attested  $asset (run $run)"
done
