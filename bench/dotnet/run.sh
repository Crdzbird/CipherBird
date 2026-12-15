#!/bin/sh
# Builds and runs the .NET harness: the CipherBird .NET binding (project
# reference) against System.Security.Cryptography and BouncyCastle.Cryptography.
#   bench/dotnet/run.sh           full run into bench/results/raw/dotnet.jsonl
#   bench/dotnet/run.sh --quick   about 0.1 s per operation into bench/results/quick/dotnet.jsonl
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
BUILD="$HERE/build"

MODE=full
OUT="$ROOT/bench/results/raw/dotnet.jsonl"
if [ "${1:-}" = "--quick" ]; then
  MODE=quick
  OUT="$ROOT/bench/results/quick/dotnet.jsonl"
fi
CIPHERBIRD_LIBRARY=${CIPHERBIRD_LIBRARY:-$ROOT/bridge/bindings/cipherbird_dart/native/darwin-arm64/libcipherbird.dylib}
export CIPHERBIRD_LIBRARY
DOTNET_CLI_TELEMETRY_OPTOUT=1
export DOTNET_CLI_TELEMETRY_OPTOUT
# Tier up after 30 calls instead of after a 100 ms quiet period, so the
# 0.2 s warm-up reaches optimized (tier 1) code like a long-running process.
DOTNET_TC_CallCountingDelayMs=0
export DOTNET_TC_CallCountingDelayMs

dotnet build "$HERE/CipherBird.Bench.csproj" -c Release --nologo -v quiet --artifacts-path "$BUILD" -p:RestoreLockedMode=true
dotnet "$BUILD/bin/CipherBird.Bench/release/CipherBird.Bench.dll" "$MODE" "$OUT"
echo "wrote $OUT"
