#!/bin/sh
# Builds and runs the Swift harness: CipherBird through its C ABI (the Swift
# binding is the C header imported with -import-objc-header, as in
# bridge/bindings/swift/cli) against CryptoKit, compiled with -O.
#   bench/swift/run.sh           full run into bench/results/raw/swift.jsonl
#   bench/swift/run.sh --quick   about 0.1 s per operation into bench/results/quick/swift.jsonl
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
BUILD="$HERE/build"

MODE=full
OUT="$ROOT/bench/results/raw/swift.jsonl"
if [ "${1:-}" = "--quick" ]; then
  MODE=quick
  OUT="$ROOT/bench/results/quick/swift.jsonl"
fi
CIPHERBIRD_LIBRARY=${CIPHERBIRD_LIBRARY:-$ROOT/bridge/bindings/cipherbird_dart/native/darwin-arm64/libcipherbird.dylib}

# The engine's install name is @rpath/libcipherbird_c.dylib, so link and load
# it through a link of that name to CIPHERBIRD_LIBRARY.
mkdir -p "$BUILD"
ln -sf "$CIPHERBIRD_LIBRARY" "$BUILD/libcipherbird_c.dylib"
swiftc -O -target arm64-apple-macos26.0 -import-objc-header "$ROOT/bridge/cipherbird_c.h" \
  "$HERE"/Sources/*.swift -L "$BUILD" -lcipherbird_c -Xlinker -rpath -Xlinker "$BUILD" \
  -o "$BUILD/cipherbird-bench-swift"
"$BUILD/cipherbird-bench-swift" "$MODE" "$OUT"
echo "wrote $OUT"
