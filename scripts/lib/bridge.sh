# The C ABI bridge for the platform scripts that compile it directly instead
# of through CMake. Source this file, then:
#
#   BRIDGE_SOURCES   every translation unit of bridge/src, one per feature;
#                    each guards itself by the feature macros of the profile
#
#   compile_bridge OUT_DIR COMPILER [FLAG...]
#                    writes OUT_DIR/cipherbird_bridge.cpp, which includes every
#                    source but zstd.cpp by name (a path inside the file would
#                    not pass through MSYS2's path translation), compiles it,
#                    zstd.cpp and src/codecs.cpp into OUT_DIR with the given
#                    compiler command and sets BRIDGE_OBJECTS to the three
#                    objects. A failed compile prints its log and returns 1.
#
# The shipped engines compile the bridge as one unity translation unit: with
# GCC the Engines run measured the separately compiled files up to 212 KB
# larger (the Windows dll), while the unity unit produces the code of the
# former single file. Link with the compile's optimization flag too: Apple's
# clang driver passes it on to ld. zstd.cpp and src/codecs.cpp (the
# steganography codecs, empty without CIPHERBIRD_HAS_STEGO) stay units of
# their own so their macros reach no other file. The CMake test build
# compiles every file separately, which keeps each one complete.
BRIDGE_SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/bridge/src"
BRIDGE_SOURCES=("$BRIDGE_SOURCE_DIR"/*.cpp)
BRIDGE_CODECS_SOURCE="$(cd "$BRIDGE_SOURCE_DIR/../.." && pwd)/src/codecs.cpp"

compile_bridge_unit() {
    local src="$1" obj="$2"
    shift 2
    if "$@" -I "$BRIDGE_SOURCE_DIR" -c "$src" -o "$obj" > "$obj.log" 2>&1; then
        rm -f "$obj.log"
        return 0
    fi
    echo "compiling $(basename "$src") failed:" >&2
    cat "$obj.log" >&2
    return 1
}

compile_bridge() {
    local out="$1"
    shift
    local unity="$out/cipherbird_bridge.cpp" src
    mkdir -p "$out"
    : > "$unity"
    for src in "${BRIDGE_SOURCES[@]}"; do
        [[ "$(basename "$src")" == zstd.cpp ]] && continue
        printf '#include "%s"\n' "$(basename "$src")" >> "$unity"
    done
    BRIDGE_OBJECTS=("$out/cipherbird_bridge.o" "$out/zstd.o" "$out/codecs.o")
    compile_bridge_unit "$unity" "$out/cipherbird_bridge.o" "$@" || return 1
    compile_bridge_unit "$BRIDGE_SOURCE_DIR/zstd.cpp" "$out/zstd.o" "$@" || return 1
    compile_bridge_unit "$BRIDGE_CODECS_SOURCE" "$out/codecs.o" "$@"
}
