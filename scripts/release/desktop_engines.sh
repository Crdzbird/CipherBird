#!/usr/bin/env bash
# The desktop engines the packages do not commit (Linux, Windows and Intel
# macOS), and the static archives built with them, staged under their release
# asset names. They are not in the
# repository: bridge/bindings/cipherbird/desktop_engines.sha256 pins their
# SHA-256 (the plugin reads only its own engines from it), and
# desktop_engines.run names the Engines workflow run that built them.
#
#   desktop_engines.sh pin <run-id>   record the run and the SHA-256 of its
#                                     attested desktop engines (import step)
#   desktop_engines.sh stage <dir>    download the pinned run's engines into
#                                     <dir> and refuse any that is not
#                                     attested or not the pinned content
#                                     (release step)
# Requires gh with access to the repository.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REPO="${GITHUB_REPOSITORY:-Crdzbird/CipherBird}"
PLUGIN="$ROOT/bridge/bindings/cipherbird"
PINS="$PLUGIN/desktop_engines.sha256"
RUNFILE="$PLUGIN/desktop_engines.run"
ARTIFACTS=(engine-linux-x64 engine-linux-arm64 engine-windows-x64 engine-darwin-x64
           static-linux-x64 static-linux-arm64 static-windows-x64 static-darwin-arm64 static-darwin-x64)
FILES=(libcipherbird.so libcipherbird.so cipherbird.dll libcipherbird_c.dylib
       libcipherbird_c.a libcipherbird_c.a libcipherbird_c.a libcipherbird_c.a libcipherbird_c.a)
ASSETS=(libcipherbird-linux-x64.so libcipherbird-linux-arm64.so cipherbird-windows-x64.dll libcipherbird-darwin-x64.dylib
        libcipherbird_c-linux-x64.a libcipherbird_c-linux-arm64.a libcipherbird_c-windows-x64-mingw.a
        libcipherbird_c-darwin-arm64.a libcipherbird_c-darwin-x64.a)

die() { echo "ERROR: $*" >&2; exit 1; }
# Hashed from stdin: given a path with a backslash, Git Bash's sha256sum
# prefixes the hash with one.
sha256() { if command -v sha256sum > /dev/null 2>&1; then sha256sum; else shasum -a 256; fi < "$1" | cut -d' ' -f1; }

# Downloads run's desktop engines into dir under their asset names and
# checks that each carries this repository's build provenance attestation.
fetch() {
    local run="$1" dir="$2" work i
    work="$(mktemp -d)"
    mkdir -p "$dir"
    for i in "${!ARTIFACTS[@]}"; do
        gh run download "$run" --repo "$REPO" --name "${ARTIFACTS[$i]}" --dir "$work/${ARTIFACTS[$i]}" \
            || die "run $run has no artifact ${ARTIFACTS[$i]} (expired or never built)"
        cp "$work/${ARTIFACTS[$i]}/${FILES[$i]}" "$dir/${ASSETS[$i]}"
        gh attestation verify "$dir/${ASSETS[$i]}" --repo "$REPO" > /dev/null \
            || die "${ASSETS[$i]} from run $run carries no attestation from $REPO"
        echo "attested  ${ASSETS[$i]} (run $run)"
    done
    rm -rf "$work"
}

case "${1:-}" in
    pin)
        run="${2:?usage: desktop_engines.sh pin <run-id>}"
        work="$(mktemp -d)"
        fetch "$run" "$work"
        : > "$PINS.new"
        for asset in "${ASSETS[@]}"; do
            printf '%s  %s\n' "$(sha256 "$work/$asset")" "$asset" >> "$PINS.new"
        done
        mv "$PINS.new" "$PINS"
        echo "$run" > "$RUNFILE"
        rm -rf "$work"
        cat "$PINS"
        ;;
    stage)
        dir="${2:?usage: desktop_engines.sh stage <dir>}"
        [[ -f "$PINS" && -f "$RUNFILE" ]] || die "no pinned desktop engines: run desktop_engines.sh pin <run-id>"
        fetch "$(tr -d '[:space:]' < "$RUNFILE")" "$dir"
        for asset in "${ASSETS[@]}"; do
            want="$(awk -v a="$asset" '$2 == a {print $1}' "$PINS")"
            have="$(sha256 "$dir/$asset")"
            [[ -n "$want" && "$have" == "$want" ]] || die "$asset is $have, but the package pins ${want:-nothing}"
            echo "pinned    $asset $have"
        done
        ;;
    *)
        die "usage: desktop_engines.sh pin <run-id> | stage <dir>"
        ;;
esac
