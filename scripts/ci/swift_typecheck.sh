#!/usr/bin/env bash
# Typechecks every Swift source that calls the C ABI against the current
# bridge/cipherbird_c.h: each command-line tool on its own, the SwiftUI demo
# as one module, and the slice tests (their Bundle.module comes from a
# SwiftPM build, so that one error is expected here). Catches a header
# change that breaks Swift callers no other job compiles.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SWIFT="$ROOT/bridge/bindings/swift"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
printf 'module CipherBirdC {\n  header "%s/bridge/cipherbird_c.h"\n  export *\n}\n' "$ROOT" > "$WORK/module.modulemap"
status=0
for tool in "$SWIFT"/cli/*.swift; do
    if swiftc -typecheck -import-objc-header "$ROOT/bridge/cipherbird_c.h" "$tool" > "$WORK/out.txt" 2>&1; then
        echo "ok        cli/$(basename "$tool")"
    else
        cat "$WORK/out.txt"; echo "FAIL      cli/$(basename "$tool")"; status=1
    fi
done
if swiftc -typecheck -I "$WORK" $(find "$SWIFT/Sources/CipherBirdDemo" -name '*.swift') > "$WORK/out.txt" 2>&1; then
    echo "ok        Sources/CipherBirdDemo"
else
    cat "$WORK/out.txt"; echo "FAIL      Sources/CipherBirdDemo"; status=1
fi
dev="$(xcrun --show-sdk-platform-path)/Developer"
swiftc -typecheck -I "$WORK" -F "$dev/Library/Frameworks" -I "$dev/usr/lib" \
    "$SWIFT"/SliceTests/Tests/CipherBirdSliceTests/*.swift > "$WORK/out.txt" 2>&1 || true
if grep "error:" "$WORK/out.txt" | grep -v "type 'Bundle' has no member 'module'" | grep -q .; then
    cat "$WORK/out.txt"; echo "FAIL      SliceTests"; status=1
else
    echo "ok        SliceTests"
fi
exit $status
