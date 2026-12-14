#!/usr/bin/env bash
# Builds the cipherbird-jvm jar from whatever engines are staged under
# bridge/bindings/cipherbird-jvm/native/, publishes it to the project's local
# Maven repository, then compiles and runs a small program against that jar
# alone with no CIPHERBIRD_LIBRARY, so the engine is found the way a Maven
# or Gradle consumer finds it. Fails if the jar lacks an engine for this
# machine.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="$(cat "$ROOT/VERSION")"
JVM="$ROOT/bridge/bindings/cipherbird-jvm"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
unset CIPHERBIRD_LIBRARY
(cd "$JVM" && ./gradlew --no-daemon -q publishAllPublicationsToLocalRepository)
JAR="$JVM/build/maven/io/github/crdzbird/cipherbird-jvm/$VERSION/cipherbird-jvm-$VERSION.jar"
unzip -l "$JAR" | awk '/native\/.+\/./{print "packed    " $4}'
if command -v cygpath > /dev/null 2>&1; then
    WORK="$(cygpath -m "$WORK")"
    JAR="$(cygpath -m "$JAR")"
fi
cat > "$WORK/App.java" <<'JAVA'
import cipherbird.CipherBird;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;

public final class App {
    public static void main(String[] args) {
        try (CipherBird c = new CipherBird()) {
            c.init();
            String digest = HexFormat.of().formatHex(c.sha256("abc".getBytes(StandardCharsets.US_ASCII)));
            System.out.println("engine " + c.version() + ", sha256(abc) " + digest);
            System.exit(digest.equals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") ? 0 : 1);
        }
    }
}
JAVA
javac -cp "$JAR" -d "$WORK/classes" "$WORK/App.java"
SEP=":"
[[ "$(uname -s)" == MINGW* || "$(uname -s)" == MSYS* ]] && SEP=";"
java --enable-native-access=ALL-UNNAMED -cp "$JAR$SEP$WORK/classes" App
echo "the packed engine loads from the jar"
