#!/usr/bin/env bash
# Stages the npm package's Linux and Windows engines. They are not committed:
# they are the pinned, attested desktop engines that
# bridge/bindings/cipherbird/desktop_engines.sha256 names, copied under the
# file names the Node loader looks for. The macOS engine is committed and
# attested like the other shipped engines. Run before `npm publish`.
# Requires gh with access to the repository.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PRE="$ROOT/bridge/bindings/cipherbird-node/prebuilds"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
bash "$ROOT/scripts/release/desktop_engines.sh" stage "$WORK"
place() {
    mkdir -p "$PRE/$1"
    cp "$WORK/$2" "$PRE/$1/$3"
    echo "staged    prebuilds/$1/$3"
}
place linux-x64 libcipherbird-linux-x64.so libcipherbird.so
place linux-arm64 libcipherbird-linux-arm64.so libcipherbird.so
place win32-x64 cipherbird-windows-x64.dll libcipherbird.dll
