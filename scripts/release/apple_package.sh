#!/usr/bin/env bash
# The Swift package's binary: CipherBird.xcframework.zip, exactly as the
# Engines workflow zipped it. Package.swift at the repository root downloads
# it from the release of the version in VERSION and checks it against the
# SHA-256 recorded there; this script records that SHA-256 and stages the zip
# for the release.
#
#   apple_package.sh pin <run-id>   write the zip's SHA-256 into Package.swift
#                                   (import step)
#   apple_package.sh stage <dir>    download the zip from the run named in
#                                   bridge/bindings/cipherbird/desktop_engines.run,
#                                   refuse it unless it matches Package.swift
#                                   and every framework in it is attested
#                                   (release step)
# Requires gh with access to the repository.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REPO="${GITHUB_REPOSITORY:-Crdzbird/CipherBird}"
MANIFEST="$ROOT/Package.swift"
RUNFILE="$ROOT/bridge/bindings/cipherbird/desktop_engines.run"
ZIP=CipherBird.xcframework.zip
SLICES=(ios-arm64/CipherBird.framework/CipherBird
        ios-arm64-simulator/CipherBird.framework/CipherBird
        macos-arm64/CipherBird.framework/Versions/A/CipherBird)

die() { echo "ERROR: $*" >&2; exit 1; }
sha256() { if command -v sha256sum > /dev/null 2>&1; then sha256sum; else shasum -a 256; fi < "$1" | cut -d' ' -f1; }

fetch() {
    gh run download "$1" --repo "$REPO" --name engine-apple --dir "$2" \
        || die "run $1 has no artifact engine-apple (expired or never built)"
    [[ -f "$2/$ZIP" ]] || die "engine-apple of run $1 holds no $ZIP"
}

case "${1:-}" in
    pin)
        run="${2:?usage: apple_package.sh pin <run-id>}"
        work="$(mktemp -d)"
        fetch "$run" "$work"
        sum="$(sha256 "$work/$ZIP")"
        python3 - "$MANIFEST" "$sum" <<'PY'
import re, sys
path, digest = sys.argv[1], sys.argv[2]
text = open(path).read()
text, n = re.subn(r'checksum: "[0-9a-f]*"', f'checksum: "{digest}"', text)
if n != 1:
    sys.exit(f"{path}: expected one checksum line, found {n}")
open(path, 'w').write(text)
PY
        rm -rf "$work"
        echo "pinned    $ZIP $sum (run $run)"
        ;;
    stage)
        dir="${2:?usage: apple_package.sh stage <dir>}"
        [[ -f "$RUNFILE" ]] || die "no pinned engines run in $RUNFILE"
        run="$(tr -d '[:space:]' < "$RUNFILE")"
        want="$(sed -n 's/.*checksum: "\([0-9a-f]*\)".*/\1/p' "$MANIFEST")"
        work="$(mktemp -d)"
        fetch "$run" "$work"
        have="$(sha256 "$work/$ZIP")"
        [[ "$have" == "$want" ]] || die "$ZIP of run $run is $have, but Package.swift pins ${want:-nothing}"
        mkdir -p "$work/x"
        (cd "$work/x" && unzip -q "../$ZIP")
        for slice in "${SLICES[@]}"; do
            gh attestation verify "$work/x/CipherBird.xcframework/$slice" --repo "$REPO" > /dev/null \
                || die "$slice in $ZIP carries no attestation from $REPO"
            echo "attested  $slice"
        done
        mkdir -p "$dir"
        cp "$work/$ZIP" "$dir/$ZIP"
        rm -rf "$work"
        echo "pinned    $ZIP $have"
        ;;
    *)
        die "usage: apple_package.sh pin <run-id> | stage <dir>"
        ;;
esac
