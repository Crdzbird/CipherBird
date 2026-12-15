#!/bin/sh
# Builds and runs the JVM harness: the CipherBird JVM binding (built with its
# own Gradle wrapper) against the JDK's providers and Bouncy Castle.
#   bench/jvm/run.sh           full run into bench/results/raw/java.jsonl
#   bench/jvm/run.sh --quick   about 0.1 s per operation into bench/results/quick/java.jsonl
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
BINDING="$ROOT/bridge/bindings/cipherbird-jvm"
BUILD="$HERE/build"

MODE=full
OUT="$ROOT/bench/results/raw/java.jsonl"
if [ "${1:-}" = "--quick" ]; then
  MODE=quick
  OUT="$ROOT/bench/results/quick/java.jsonl"
fi
CIPHERBIRD_LIBRARY=${CIPHERBIRD_LIBRARY:-$ROOT/bridge/bindings/cipherbird_dart/native/darwin-arm64/libcipherbird.dylib}
export CIPHERBIRD_LIBRARY

VERSION=$(sed -n 's/^cipherbird.version=//p' "$BINDING/gradle.properties")
CIPHERBIRD_BENCH_BINDING_BUILD="$BUILD/binding" "$BINDING/gradlew" -q -p "$BINDING" \
  --project-cache-dir "$BUILD/gradle" -I "$HERE/binding.init.gradle.kts" jar
mvn -q -f "$HERE/pom.xml" dependency:copy-dependencies -DoutputDirectory="$BUILD/lib"

CP="$BUILD/binding/libs/cipherbird-jvm-$VERSION.jar:$BUILD/lib/*"
rm -rf "$BUILD/classes"
javac --release 24 -Xlint:all -Werror -cp "$CP" -d "$BUILD/classes" "$HERE"/src/bench/*.java
java --enable-native-access=ALL-UNNAMED -cp "$BUILD/classes:$CP" bench.Main "$MODE" "$OUT" "$VERSION"
echo "wrote $OUT"
