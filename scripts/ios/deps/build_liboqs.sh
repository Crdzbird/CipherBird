#!/usr/bin/env bash
# Cross-compile liboqs (post-quantum) for one slice.
# Depends on libcrypto (OpenSSL) already being installed in the slice prefix.
# Usage: build_liboqs.sh <slice>

set -euo pipefail
SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
source "$SCRIPT_DIR/../lib/common.sh"

SLICE="${1:-}"
[[ -z "$SLICE" ]] && die "Usage: $0 <iphoneos|iphonesimulator|macosx|watchos|watchsimulator>"

if is_built "$SLICE" "liboqs"; then
    ok "liboqs already built for $SLICE"
    exit 0
fi

# Require OpenSSL first
for arch in $(slice_arches "$SLICE"); do
    if [[ ! -f "$(arch_prefix "$SLICE" "$arch")/lib/libcrypto.a" ]]; then
        die "libcrypto.a missing: run build_openssl.sh $SLICE first"
    fi
done

log "Building liboqs $LIBOQS_VERSION for $SLICE (PQ algorithms only)"

ARCHIVE_URL="https://github.com/open-quantum-safe/liboqs/archive/refs/tags/${LIBOQS_VERSION}.tar.gz"
ARCHIVE="$(fetch_tarball "$ARCHIVE_URL" "liboqs-${LIBOQS_VERSION}.tar.gz")"

PREFIX="$(slice_prefix "$SLICE")"
WORK="$BUILD_ROOT/deps/liboqs/$SLICE"

rm -rf "$WORK"
mkdir -p "$WORK/src"
extract_to "$ARCHIVE" "$WORK/src"

PLATFORM="$(slice_cmake_platform "$SLICE")"

# Minimal algorithm whitelist — only what pq.hpp actually uses.
# OQS_MINIMAL_BUILD takes liboqs *build identifiers* (e.g. KEM_ml_kem_768),
# NOT runtime names (ML-KEM-768). The latter match nothing and silently
# produce a liboqs with every algorithm disabled.
ALGS="KEM_ml_kem_512;KEM_ml_kem_768;KEM_ml_kem_1024;KEM_ntruprime_sntrup761"
ALGS+=";SIG_ml_dsa_44;SIG_ml_dsa_65;SIG_ml_dsa_87"
# SLH-DSA 'pure' variants (both SHA2 and SHAKE, levels 128/192/256, s+f)
for hash in sha2 shake; do
    for lvl in 128s 128f 192s 192f 256s 256f; do
        ALGS+=";SIG_slh_dsa_pure_${hash}_${lvl}"
    done
done

# arm64_32 (watchOS, 32-bit pointers) takes liboqs's portable C code: its
# aarch64 code paths assume 64-bit pointers. liboqs offers that only for a
# processor it does not recognise, and "arm64_32" would match its arm64 check.
liboqs_arch_args() {
    if [[ "$1" == "arm64_32" ]]; then
        echo "-DIOS_SYSTEM_PROCESSOR=armv8-ilp32 -DOQS_PERMIT_UNSUPPORTED_ARCHITECTURE=ON"
    fi
}

# One configure per arch (a fat slice gets a build dir per arch), each against
# that arch's libcrypto and installed into its arch prefix.
for arch in $(slice_arches "$SLICE"); do
    build="$WORK/build"
    slice_is_fat "$SLICE" && build="$WORK/build-$arch"
    dest="$(arch_prefix "$SLICE" "$arch")"

    log "liboqs: configuring with minimal alg set ($arch)"
    # shellcheck disable=SC2046
    cmake -B "$build" -S "$WORK/src" -G Ninja \
        -DCMAKE_TOOLCHAIN_FILE="$REPO_ROOT/cmake/ios.toolchain.cmake" \
        -DIOS_PLATFORM="$PLATFORM" \
        -DIOS_ARCH="$arch" \
        $(liboqs_arch_args "$arch") \
        -DCMAKE_BUILD_TYPE=Release \
        -DBUILD_SHARED_LIBS=OFF \
        -DOQS_BUILD_ONLY_LIB=ON \
        -DOQS_USE_OPENSSL=ON \
        -DOPENSSL_ROOT_DIR="$dest" \
        -DOPENSSL_CRYPTO_LIBRARY="$dest/lib/libcrypto.a" \
        -DOPENSSL_INCLUDE_DIR="$dest/include" \
        -DOQS_DIST_BUILD=ON \
        -DOQS_MINIMAL_BUILD="$ALGS" \
        -DCMAKE_INSTALL_PREFIX="$dest" \
        > "$WORK/cmake.log" 2>&1 || { tail -60 "$WORK/cmake.log"; die "liboqs configure failed"; }

    cmake --build "$build" --target install -j"$(sysctl -n hw.ncpu)" \
        > "$WORK/build.log" 2>&1 || { tail -60 "$WORK/build.log"; die "liboqs build failed"; }
done

mark_built "$SLICE" "liboqs"
ok "liboqs installed to $PREFIX"
