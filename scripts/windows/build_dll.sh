#!/usr/bin/env bash
# Build the Windows x64 engine, cipherbird.dll, with mingw-w64 from the same
# hash-pinned sources and the same pinned blst commit as every other shipped
# engine. Runs natively on Windows in an MSYS2 MINGW64 shell (pacman -S
# mingw-w64-x86_64-toolchain mingw-w64-x86_64-cmake mingw-w64-x86_64-ninja
# autoconf automake libtool make perl git), which is how CI and the plugin's
# windows/CMakeLists.txt build it, or as a cross build on macOS (brew install
# mingw-w64 cmake ninja autoconf automake libtool) or Linux (apt-get install
# mingw-w64 cmake ninja-build autoconf automake libtool). The dll links
# libstdc++, libgcc and winpthread statically, so it needs only DLLs that ship
# with Windows 10 and later. Output: build/windows/x64/cipherbird.dll
#
# With --with-static it also builds libcipherbird_c.a, the C ABI object and
# every dependency archive merged into one MinGW static archive (not an MSVC
# .lib). Its C ABI object is compiled with CIPHERBIRD_STATIC, so it carries
# no dllexport and a DLL that links the archive does not re-export the
# CipherBird API. A program linking it defines CIPHERBIRD_STATIC and links
# -lstdc++ -lws2_32 -lcrypt32 -lbcrypt -ladvapi32 -luser32 (with -static for
# a self-contained .exe). In a native build the archive is linked into
# tests/static/static_link_check.c and run before the script succeeds.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
source "$REPO_ROOT/scripts/lib/toolchain_pins.sh"
LIBSODIUM_VERSION="1.0.22"
BLAKE3_VERSION="1.8.9"
OPENSSL_VERSION="3.5.10"
LIBOQS_VERSION="0.17.0"
SECP256K1_VERSION="0.8.0"
HOST="${MINGW_HOST:-x86_64-w64-mingw32}"
case "$(uname -s)" in
    MINGW*|MSYS*) NATIVE=1 ;;
    *) NATIVE=0 ;;
esac

# The mingw-w64 tool named $1: host-prefixed in a cross build, and in an
# MSYS2 MINGW64 shell the prefixed name when the toolchain has one, else the
# plain one, which there is the mingw-w64 tool itself.
tool() {
    if command -v "$HOST-$1" > /dev/null 2>&1 || [[ "$NATIVE" == 0 ]]; then
        echo "$HOST-$1"
    else
        echo "$1"
    fi
}
CC="$(tool gcc)"
CXX="$(tool g++)"
AR="$(tool ar)"
STRIP="$(tool strip)"
OBJCOPY="$(tool objcopy)"
OBJDUMP="$(tool objdump)"
WINDRES="$(tool windres)"

# A path as the native Windows CMake of an MSYS2 shell reads it (C:/...); the
# unchanged path in a cross build.
winpath() {
    if [[ "$NATIVE" == 1 ]]; then cygpath -m "$1"; else echo "$1"; fi
}
SRC_DIR="$REPO_ROOT/third_party/windows/src"
PREFIX="$REPO_ROOT/third_party/windows/x86_64"
BUILD_ROOT="$REPO_ROOT/build/windows-deps"
OUT="$REPO_ROOT/build/windows$PROFILE_SUFFIX/x64"
JOBS="$(sysctl -n hw.ncpu 2>/dev/null || nproc 2>/dev/null || echo 4)"
mkdir -p "$SRC_DIR" "$PREFIX/lib" "$PREFIX/include" "$BUILD_ROOT" "$OUT"

die() { echo "ERROR: $*" >&2; exit 1; }
log() { echo "==> $*" >&2; }

command -v "$CXX" > /dev/null || die "$CXX not found: install mingw-w64"

fetch_tarball() {
    local url="$1" name="$2" archive="$SRC_DIR/$2"
    if [[ ! -f "$archive" ]]; then
        for mirror in "$REPO_ROOT/third_party/android/src/$name" "$REPO_ROOT/third_party/ios/src/$name"; do
            [[ -f "$mirror" ]] && cp "$mirror" "$archive" && break
        done
    fi
    if [[ ! -f "$archive" ]]; then
        log "Downloading $name"
        curl -fsSL -o "$archive.part" "$url" || { rm -f "$archive.part"; die "download failed: $url"; }
        mv "$archive.part" "$archive"
    fi
    verify_source_sha256 "$archive" || { rm -f "$archive"; die "refusing to build from an unverified $name"; }
    echo "$archive"
}

unpack() {
    local archive="$1" work="$2"
    rm -rf "$work"; mkdir -p "$work/src"
    tar -xf "$archive" -C "$work/src" --strip-components=1
}

TOOLCHAIN="$BUILD_ROOT/mingw.cmake"
cat > "$TOOLCHAIN" <<EOF
set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_PROCESSOR AMD64)
set(CMAKE_C_COMPILER $CC)
set(CMAKE_CXX_COMPILER $CXX)
set(CMAKE_ASM_COMPILER $CC)
set(CMAKE_RC_COMPILER $WINDRES)
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH $(winpath "$PREFIX"))
EOF

# memset_explicit (C23) is in the C runtime of a current mingw-w64 only. With
# it, the static archive would not link with an older toolchain, so configure
# is told it is missing. sodium_memzero then wipes with libsodium's volatile
# byte loop: libsodium takes SecureZeroMemory only where __CRT_INLINE is
# undefined, and the mingw-w64 headers define it.
if [[ ! -f "$PREFIX/lib/libsodium.a" ]]; then
    log "libsodium $LIBSODIUM_VERSION"
    A="$(fetch_tarball "https://download.libsodium.org/libsodium/releases/libsodium-${LIBSODIUM_VERSION}.tar.gz" "libsodium-${LIBSODIUM_VERSION}.tar.gz")"
    W="$BUILD_ROOT/libsodium"; unpack "$A" "$W"
    (cd "$W/src" && CFLAGS="-O2 $SECTION_CFLAGS" ./configure --host="$HOST" --prefix="$PREFIX" --disable-shared --enable-static \
        --disable-ssp ac_cv_func_memset_explicit=no > "$W/configure.log" 2>&1 \
        && make -j"$JOBS" > "$W/make.log" 2>&1 && make install > "$W/install.log" 2>&1) || { tail -40 "$W"/*.log; die "libsodium failed"; }
fi

if [[ ! -f "$PREFIX/lib/libblake3.a" ]]; then
    log "blake3 $BLAKE3_VERSION"
    A="$(fetch_tarball "https://github.com/BLAKE3-team/BLAKE3/archive/refs/tags/${BLAKE3_VERSION}.tar.gz" "blake3-${BLAKE3_VERSION}.tar.gz")"
    W="$BUILD_ROOT/blake3"; unpack "$A" "$W"
    CFLAGS="$SECTION_CFLAGS" cmake -S "$W/src/c" -B "$W/build" -G Ninja -DCMAKE_TOOLCHAIN_FILE="$(winpath "$TOOLCHAIN")" -DCMAKE_BUILD_TYPE=Release \
        -DBUILD_SHARED_LIBS=OFF -DCMAKE_INSTALL_PREFIX="$(winpath "$PREFIX")" -DCMAKE_INSTALL_LIBDIR=lib > "$W/cmake.log" 2>&1 \
        && cmake --build "$W/build" --target install -j"$JOBS" > "$W/build.log" 2>&1 || { tail -40 "$W"/*.log; die "blake3 failed"; }
fi

if [[ ! -f "$PREFIX/lib/libcrypto.a" ]]; then
    log "openssl $OPENSSL_VERSION (libcrypto only)"
    A="$(fetch_tarball "https://www.openssl.org/source/openssl-${OPENSSL_VERSION}.tar.gz" "openssl-${OPENSSL_VERSION}.tar.gz")"
    W="$BUILD_ROOT/openssl"; unpack "$A" "$W"
    CROSS=()
    [[ "$NATIVE" == 0 ]] && CROSS=(--cross-compile-prefix="$HOST-")
    (cd "$W/src" && ./Configure mingw64 ${CROSS[@]+"${CROSS[@]}"} $SECTION_CFLAGS no-shared no-dso no-hw no-engine no-tests \
        no-apps no-docs no-ssl3 no-ssl3-method no-weak-ssl-ciphers no-zlib $(bash "$REPO_ROOT/scripts/lib/openssl_trim.sh" desktop) \
        --prefix="$W/install" --libdir=lib > "$W/configure.log" 2>&1 \
        && make -j"$JOBS" build_libs > "$W/make.log" 2>&1 && make install_dev > "$W/install.log" 2>&1) || { tail -60 "$W"/*.log; die "openssl failed"; }
    cp "$W/install/lib/libcrypto.a" "$PREFIX/lib/"
    cp -R "$W/install/include/"* "$PREFIX/include/"
fi

if [[ ! -f "$PREFIX/lib/liboqs.a" ]]; then
    log "liboqs $LIBOQS_VERSION"
    A="$(fetch_tarball "https://github.com/open-quantum-safe/liboqs/archive/refs/tags/${LIBOQS_VERSION}.tar.gz" "liboqs-${LIBOQS_VERSION}.tar.gz")"
    W="$BUILD_ROOT/liboqs"; unpack "$A" "$W"
    ALGS="KEM_ml_kem_512;KEM_ml_kem_768;KEM_ml_kem_1024;KEM_ntruprime_sntrup761;SIG_ml_dsa_44;SIG_ml_dsa_65;SIG_ml_dsa_87"
    for hash in sha2 shake; do
        for lvl in 128s 128f 192s 192f 256s 256f; do ALGS+=";SIG_slh_dsa_pure_${hash}_${lvl}"; done
    done
    CFLAGS="$SECTION_CFLAGS" cmake -S "$W/src" -B "$W/build" -G Ninja -DCMAKE_TOOLCHAIN_FILE="$(winpath "$TOOLCHAIN")" -DCMAKE_BUILD_TYPE=Release \
        -DBUILD_SHARED_LIBS=OFF -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=ON \
        -DOPENSSL_ROOT_DIR="$(winpath "$PREFIX")" -DOPENSSL_CRYPTO_LIBRARY="$(winpath "$PREFIX/lib/libcrypto.a")" -DOPENSSL_INCLUDE_DIR="$(winpath "$PREFIX/include")" \
        -DOQS_DIST_BUILD=ON -DOQS_MINIMAL_BUILD="$ALGS" -DCMAKE_INSTALL_PREFIX="$(winpath "$PREFIX")" -DCMAKE_INSTALL_LIBDIR=lib > "$W/cmake.log" 2>&1 \
        && cmake --build "$W/build" --target install -j"$JOBS" > "$W/build.log" 2>&1 || { tail -60 "$W"/*.log; die "liboqs failed"; }
fi

if [[ ! -f "$PREFIX/lib/libblst.a" ]]; then
    log "blst $BLST_TAG"
    BLST_SRC="$SRC_DIR/blst"
    fetch_blst_pinned "$BLST_SRC" || die "could not fetch blst $BLST_TAG"
    W="$BUILD_ROOT/blst"; rm -rf "$W"; mkdir -p "$W" "$PREFIX/include/blst"
    cp "$BLST_SRC/bindings/blst.h" "$BLST_SRC/bindings/blst_aux.h" "$PREFIX/include/blst/"
    "$CC" -O2 -fno-builtin -D__BLST_PORTABLE__ $SECTION_CFLAGS -c "$BLST_SRC/build/assembly.S" -o "$W/assembly.o"
    "$CC" -O2 -fno-builtin -D__BLST_PORTABLE__ $SECTION_CFLAGS -I"$BLST_SRC/bindings" -c "$BLST_SRC/src/server.c" -o "$W/server.o"
    "$AR" rcs "$PREFIX/lib/libblst.a" "$W/assembly.o" "$W/server.o"
fi

if [[ ! -f "$PREFIX/lib/libsecp256k1.a" ]]; then
    log "secp256k1 $SECP256K1_VERSION"
    A="$(fetch_tarball "https://github.com/bitcoin-core/secp256k1/archive/refs/tags/v${SECP256K1_VERSION}.tar.gz" "secp256k1-${SECP256K1_VERSION}.tar.gz")"
    W="$BUILD_ROOT/secp256k1"; unpack "$A" "$W"
    (cd "$W/src" && ./autogen.sh > "$W/autogen.log" 2>&1 && CFLAGS="-O2 $SECTION_CFLAGS" ./configure --host="$HOST" --prefix="$PREFIX" \
        --disable-shared --enable-static --enable-module-recovery --with-ecmult-window=12 --with-ecmult-gen-kb=22 \
        --disable-benchmark --disable-tests --disable-exhaustive-tests > "$W/configure.log" 2>&1 \
        && make -j"$JOBS" > "$W/make.log" 2>&1 && make install > "$W/install.log" 2>&1) || { tail -60 "$W"/*.log; die "secp256k1 failed"; }
fi

# liboqs before 0.17.0 declared its API __declspec(dllexport) in static
# builds too, which made the dll re-export every OQS_* function. 0.17.0 no
# longer does; the copy without .drectve sections (which hold only -export
# directives) stays as a guard, so the exports remain the cipherbird_* C ABI,
# as the version script keeps them on Linux.
OQS_LINK="$BUILD_ROOT/liboqs-noexport.a"
"$OBJCOPY" --remove-section=.drectve "$PREFIX/lib/liboqs.a" "$OQS_LINK"

# The bridge stays at -O2 here: at -Os mingw-w64 GCC leaves libstdc++'s
# std::string move constructor undefined in a -static link. Per-function
# sections with --gc-sections still drop what the C ABI does not reach.
DLL="$OUT/cipherbird.dll"
source "$REPO_ROOT/scripts/lib/bridge.sh"
log "Compiling the C ABI bridge"
compile_bridge "$OUT/obj-shared" "$CXX" -std=c++20 -O2 $SECTION_CFLAGS \
    $FEATURE_DEFS -DCIPHERBIRD_BUILD_SHARED -DSODIUM_STATIC -DSECP256K1_STATIC \
    -I "$REPO_ROOT/include" -I "$PREFIX/include" \
    || die "compiling the C ABI bridge failed"
log "Linking cipherbird.dll against the pinned Windows dependency set"
"$CXX" -std=c++20 -O2 -shared \
    "${BRIDGE_OBJECTS[@]}" \
    "$PREFIX/lib/libsodium.a" "$PREFIX/lib/libblake3.a" "$OQS_LINK" \
    "$PREFIX/lib/libcrypto.a" "$PREFIX/lib/libblst.a" "$PREFIX/lib/libsecp256k1.a" \
    -static -static-libgcc -static-libstdc++ -Wl,--no-insert-timestamp -Wl,--gc-sections -lws2_32 -lcrypt32 -lbcrypt -ladvapi32 -luser32 \
    -o "$DLL" > "$OUT/link.log" 2>&1 \
    || { cat "$OUT/link.log"; die "cipherbird.dll link failed"; }
"$STRIP" --strip-unneeded "$DLL"

IMPORTS="$("$OBJDUMP" -p "$DLL" | awk '/DLL Name:/ {print $3}' | sort -u)"
EXTERNAL="$(echo "$IMPORTS" | grep -viE '^(kernel32|advapi32|bcrypt|crypt32|ws2_32|user32|msvcrt|api-ms-win-[a-z0-9-]+)\.dll$' || true)"
[[ -z "$EXTERNAL" ]] || die "cipherbird.dll imports libraries Windows does not ship: $EXTERNAL"
EXPORTS="$("$OBJDUMP" -p "$DLL" | awk '/\[Ordinal\/Name Pointer\] Table/ {t=1; next} t && NF==0 {t=0} t && /\]/ {print $NF}')"
FOREIGN="$(echo "$EXPORTS" | grep -v '^cipherbird_' || true)"
[[ -z "$FOREIGN" ]] || die "cipherbird.dll exports more than the C ABI: $(echo "$FOREIGN" | head -5 | tr '\n' ' ')"
SYMS="$(echo "$EXPORTS" | grep -c '^cipherbird_' || true)"
HDR="$(grep '^CRYPTO_API' "$REPO_ROOT/bridge/cipherbird_c.h" | grep -vc _for_testing)"
[[ "$SYMS" == "$HDR" ]] || die "export count $SYMS does not match header $HDR"
echo "imports: $(echo "$IMPORTS" | tr '\n' ' ')"
echo "Built $DLL ($SYMS exports, $(du -h "$DLL" | cut -f1))"

[[ "${1:-}" == "--with-static" ]] || exit 0
ARCHIVE="$OUT/libcipherbird_c.a"
compile_bridge "$OUT/obj-static" "$CXX" -std=c++20 -O2 $SECTION_CFLAGS \
    $FEATURE_DEFS -DCIPHERBIRD_STATIC -DSODIUM_STATIC -DSECP256K1_STATIC \
    -I "$REPO_ROOT/include" -I "$PREFIX/include" \
    || die "compiling the static archive objects failed"
rm -f "$ARCHIVE"
{
    echo "create $(winpath "$ARCHIVE")"
    for obj in "${BRIDGE_OBJECTS[@]}"; do
        echo "addmod $(winpath "$obj")"
    done
    for dep in "$PREFIX/lib/libsodium.a" "$PREFIX/lib/libblake3.a" "$OQS_LINK" "$PREFIX/lib/libcrypto.a" \
               "$PREFIX/lib/libblst.a" "$PREFIX/lib/libsecp256k1.a"; do
        echo "addlib $(winpath "$dep")"
    done
    echo "save"
    echo "end"
} | "$AR" -M
rm -rf "$OUT/obj-static"
"$STRIP" --strip-debug "$ARCHIVE"
ASYMS="$("$(tool nm)" --defined-only "$ARCHIVE" 2>/dev/null | grep -c ' T cipherbird_' || true)"
[[ "$ASYMS" == "$HDR" ]] || die "archive defines $ASYMS C ABI functions, header has $HDR"
UNDEFINED="$("$(tool nm)" --undefined-only "$ARCHIVE")" || die "could not list the undefined symbols of $ARCHIVE"
! grep -qwE '(__imp_)?memset_explicit' <<< "$UNDEFINED" \
    || die "$ARCHIVE needs memset_explicit, which older mingw-w64 runtimes lack; if $PREFIX/lib/libsodium.a predates this check, remove it and build again"
bash "$REPO_ROOT/scripts/windows/check_exports.sh" "$DLL" "$ARCHIVE" "$OBJDUMP"
CHECK="$OUT/static_link_check.exe"
"$CC" -O2 -DCIPHERBIRD_STATIC -I "$REPO_ROOT/bridge" "$REPO_ROOT/tests/static/static_link_check.c" "$ARCHIVE" \
    -static -lstdc++ -lws2_32 -lcrypt32 -lbcrypt -ladvapi32 -luser32 -o "$CHECK" > "$OUT/static-check.log" 2>&1 \
    || { cat "$OUT/static-check.log"; die "a program does not link against $ARCHIVE"; }
if [[ "$NATIVE" == 1 ]]; then
    "$CHECK"
else
    echo "linked $CHECK (run it on Windows)"
fi
echo "Built $ARCHIVE ($ASYMS functions, $(du -h "$ARCHIVE" | cut -f1))"
