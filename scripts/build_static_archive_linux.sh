#!/usr/bin/env bash
# Linux counterpart of build_static_archive.sh: produces the SAME merged,
# self-contained archive build/static/libcipherbird_c.a on Linux that the macOS
# script produces with Homebrew + libtool.
#
# macOS gets its deps from Homebrew; Debian/Ubuntu has static packages only for
# libsodium and OpenSSL, so this builds the rest from source (BLAKE3 from the
# vendored tarball, liboqs, blst, and libsecp256k1 WITH the recovery module that
# the distro package omits), then merges everything into one archive with GNU ar
# (Linux has no `libtool -static`).
#
# Prereqs (Debian/Ubuntu):
#   apt-get install -y clang cmake ninja-build git pkg-config \
#       build-essential ca-certificates libsodium-dev libssl-dev
#
# Usage: scripts/build_static_archive_linux.sh [out_dir]
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
OUT="${1:-build/static}"
DEPS="$ROOT/build/linux-deps"           # staged from-source deps (lib/ + include/)
HOST="$ROOT/build/host-deps"            # scratch build trees
mkdir -p "$OUT" "$DEPS/lib" "$DEPS/include" "$HOST"

LIBOQS_VERSION="${LIBOQS_VERSION:-0.17.0}"   # matches scripts/{android,ios}/lib/common.sh
SECP_VERSION="${SECP_VERSION:-v0.8.0}"        # bitcoin-core/secp256k1 (cmake + recovery)

PIC="-DCMAKE_POSITION_INDEPENDENT_CODE=ON"

# 1. System static archives (libsodium + OpenSSL libcrypto).
sodium_dir="$(pkg-config --variable=libdir libsodium 2>/dev/null || true)"
SODIUM_A="${sodium_dir:-/usr/lib/x86_64-linux-gnu}/libsodium.a"
crypto_dir="$(pkg-config --variable=libdir libcrypto 2>/dev/null || true)"
CRYPTO_A="${crypto_dir:-/usr/lib/x86_64-linux-gnu}/libcrypto.a"
[ -f "$SODIUM_A" ] || { echo "libsodium.a not found ($SODIUM_A) — apt install libsodium-dev"; exit 1; }
[ -f "$CRYPTO_A" ] || { echo "libcrypto.a not found ($CRYPTO_A) — apt install libssl-dev"; exit 1; }

# 2. BLAKE3 from the vendored tarball.
BLAKE3_A="$HOST/blake3-build/libblake3.a"
if [ ! -f "$BLAKE3_A" ]; then
    T="$(ls third_party/*/src/blake3-*.tar.gz 2>/dev/null | head -1)"
    [ -n "$T" ] || { echo "blake3 source tarball not found under third_party/"; exit 1; }
    tar xzf "$T" -C "$HOST"
    # find (not ls GLOB1 GLOB2) so a non-matching glob doesn't fail under pipefail.
    BL="$(find "$HOST" -maxdepth 1 -type d -iname 'blake3-*' | head -1)"
    [ -n "$BL" ] || { echo "extracted BLAKE3 dir not found under $HOST"; exit 1; }
    cmake -S "$BL/c" -B "$HOST/blake3-build" -G Ninja \
        -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF $PIC >/dev/null
    cmake --build "$HOST/blake3-build" >/dev/null
    cp "$BL/c/blake3.h" "$DEPS/include/"
fi

# 3. liboqs (ML-KEM / ML-DSA / SLH-DSA).
OQS_A="$DEPS/lib/liboqs.a"
if [ ! -f "$OQS_A" ]; then
    rm -rf "$HOST/liboqs-src"
    git clone --depth 1 -b "$LIBOQS_VERSION" https://github.com/open-quantum-safe/liboqs "$HOST/liboqs-src"
    # Only the algorithms the engine exposes, as on Android and iOS. The list
    # takes liboqs build identifiers (KEM_ml_kem_768), not runtime names.
    ALGS="KEM_ml_kem_512;KEM_ml_kem_768;KEM_ml_kem_1024;KEM_ntruprime_sntrup761;SIG_ml_dsa_44;SIG_ml_dsa_65;SIG_ml_dsa_87"
    for hash in sha2 shake; do
        for lvl in 128s 128f 192s 192f 256s 256f; do
            ALGS+=";SIG_slh_dsa_pure_${hash}_${lvl}"
        done
    done
    cmake -S "$HOST/liboqs-src" -B "$HOST/liboqs-build" -G Ninja \
        -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DOQS_BUILD_ONLY_LIB=ON \
        -DOQS_DIST_BUILD=ON -DOQS_MINIMAL_BUILD="$ALGS" \
        $PIC -DCMAKE_INSTALL_PREFIX="$DEPS" >/dev/null
    cmake --build "$HOST/liboqs-build" >/dev/null
    cmake --install "$HOST/liboqs-build" >/dev/null
fi

# 4. blst (BLS12-381). Built -fPIC so it links into a Go PIE.
BLST_A="$DEPS/lib/libblst.a"
if [ ! -f "$BLST_A" ]; then
    rm -rf "$HOST/blst-src"
    git clone --depth 1 https://github.com/supranational/blst "$HOST/blst-src"
    ( cd "$HOST/blst-src" && ./build.sh -fPIC )
    cp "$HOST/blst-src/libblst.a" "$BLST_A"
    # The bridge includes <blst/blst.h>, so headers go in a blst/ subdir.
    mkdir -p "$DEPS/include/blst"
    cp "$HOST/blst-src/bindings/blst.h" "$HOST/blst-src/bindings/blst_aux.h" "$DEPS/include/blst/"
fi

# 5. libsecp256k1 WITH the recovery module (distro package omits it). The
#    ecmult window of 12 keeps the precomputed table at 128 KiB instead of the
#    1 MiB default, a few percent of verification speed for a shipped engine.
SECP_A="$DEPS/lib/libsecp256k1.a"
if [ ! -f "$SECP_A" ]; then
    rm -rf "$HOST/secp-src"
    git clone --depth 1 -b "$SECP_VERSION" https://github.com/bitcoin-core/secp256k1 "$HOST/secp-src"
    cmake -S "$HOST/secp-src" -B "$HOST/secp-build" -G Ninja \
        -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF $PIC \
        -DSECP256K1_ENABLE_MODULE_RECOVERY=ON \
        -DSECP256K1_ECMULT_WINDOW_SIZE=12 -DSECP256K1_ECMULT_GEN_KB=22 \
        -DSECP256K1_BUILD_BENCHMARK=OFF -DSECP256K1_BUILD_TESTS=OFF \
        -DSECP256K1_BUILD_EXHAUSTIVE_TESTS=OFF -DSECP256K1_BUILD_CTIME_TESTS=OFF \
        -DSECP256K1_BUILD_EXAMPLES=OFF -DCMAKE_INSTALL_PREFIX="$DEPS" >/dev/null
    cmake --build "$HOST/secp-build" >/dev/null
    cmake --install "$HOST/secp-build" >/dev/null
fi

# 6. Compile the C-ABI bridge to objects (no link), one per feature,
#    mirroring the macOS flags.
source scripts/lib/bridge.sh
compile_bridge "$OUT/obj" clang++ -std=c++20 -O2 -fPIC \
    -DCIPHERBIRD_HAS_BLAKE3=1 -DCIPHERBIRD_HAS_PQ=1 -DCIPHERBIRD_HAS_SODIUM_CRYPTO=1 -DCIPHERBIRD_HAS_STEGO=1 -DCIPHERBIRD_HAS_MEDIA_ENTROPY=1 -DCIPHERBIRD_HAS_NATIVE_COMBINERS=1 -DCIPHERBIRD_HAS_BLS=1 \
    -DCIPHERBIRD_HAS_OPENSSL=1 -DCIPHERBIRD_HAS_SECP256K1=1 \
    -I include -I "$DEPS/include"

# 7. Merge the objects + every dependency archive into one static library. GNU
#    ar has no libtool, so use an MRI script (addmod objects, addlib archives).
rm -f "$OUT/libcipherbird_c.a"
ar -M <<EOF
create $OUT/libcipherbird_c.a
$(printf 'addmod %s\n' "${BRIDGE_OBJECTS[@]}")
addlib $SODIUM_A
addlib $BLAKE3_A
addlib $OQS_A
addlib $CRYPTO_A
addlib $BLST_A
addlib $SECP_A
save
end
EOF
rm -rf "$OUT/obj"
echo "→ $OUT/libcipherbird_c.a ($(du -h "$OUT/libcipherbird_c.a" | cut -f1), self-contained)"
