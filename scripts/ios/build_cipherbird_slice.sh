#!/usr/bin/env bash
# Build cipherbird_c as a static archive for ONE slice, then merge in all its
# static dependencies so the resulting .a is a single self-contained blob.
#
# Usage: build_cipherbird_slice.sh <slice>
#   slice = iphoneos | iphonesimulator | macosx | watchos | watchsimulator
#
# A fat slice (watchos: arm64_32 + arm64) is configured, built and merged once
# per arch against that arch's dependency prefix, and the merged archives are
# then lipo-merged into one.

set -euo pipefail
SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
source "$SCRIPT_DIR/lib/common.sh"

SLICE="${1:-}"
[[ -z "$SLICE" ]] && die "Usage: $0 <iphoneos|iphonesimulator|macosx|watchos|watchsimulator>"

BUILD="$BUILD_ROOT$PROFILE_SUFFIX/$SLICE"
PLATFORM="$(slice_cmake_platform "$SLICE")"

# build_arch <arch> <deps prefix> <cmake dir> <merged archive>
build_arch() {
    local arch="$1" DEPS="$2" CMAKE_DIR="$3" MERGED="$4"

    # Sanity check: all deps must be present
    for dep in libsodium libblake3 liboqs libcrypto libblst libsecp256k1; do
        if [[ ! -f "$DEPS/lib/${dep}.a" ]]; then
            die "missing $DEPS/lib/${dep}.a: did you run build_all.sh or the dep scripts first?"
        fi
    done

    # Inline assembly written for 32-bit ARM compiles on arm64_32 (AArch64
    # with 32-bit pointers) into the 64-bit instruction, silently wrong; an
    # operand width mismatch is therefore an error on every slice.
    log "Configuring cipherbird_c for $SLICE/$arch (platform=$PLATFORM, static)"

    rm -rf "$CMAKE_DIR"
    mkdir -p "$BUILD"
    cmake -B "$CMAKE_DIR" -S "$REPO_ROOT" -G Ninja \
        -DCMAKE_TOOLCHAIN_FILE="$REPO_ROOT/cmake/ios.toolchain.cmake" \
        -DIOS_PLATFORM="$PLATFORM" \
        -DIOS_ARCH="$arch" \
        -DCMAKE_BUILD_TYPE=Release \
        -DCIPHERBIRD_STATIC=ON \
        -DCMAKE_C_FLAGS="-Werror=asm-operand-widths" \
        -DCMAKE_CXX_FLAGS="-Werror=asm-operand-widths" \
        -DCIPHERBIRD_DEPS_ROOT="$DEPS" \
        -DCIPHERBIRD_PROFILE="$CIPHERBIRD_PROFILE" \
        -DCIPHERBIRD_BUILD_EXAMPLE=OFF \
        -DCIPHERBIRD_BUILD_TESTS=OFF \
        > "$BUILD/cmake.log" 2>&1 || { tail -60 "$BUILD/cmake.log"; die "cipherbird configure failed"; }

    log "Building cipherbird_c.a for $SLICE/$arch"
    cmake --build "$CMAKE_DIR" --target cipherbird_c -j"$(sysctl -n hw.ncpu)" \
        > "$BUILD/build.log" 2>&1 || { tail -60 "$BUILD/build.log"; die "cipherbird build failed"; }

    # Locate the output archive
    local BRIDGE_A="$CMAKE_DIR/libcipherbird_c.a"
    [[ -f "$BRIDGE_A" ]] || die "expected $BRIDGE_A not found"

    # Merge bridge + all deps into one self-contained archive.
    # libtool -static is the macOS-native way; ar/ranlib would work too but
    # libtool handles the MH_OBJECT cases correctly for fat archives.
    log "Merging bridge + deps into $MERGED"
    libtool -static -o "$MERGED" \
        "$BRIDGE_A" \
        "$DEPS/lib/libsodium.a" \
        "$DEPS/lib/libblake3.a" \
        "$DEPS/lib/liboqs.a" \
        "$DEPS/lib/libcrypto.a" \
        "$DEPS/lib/libblst.a" \
        "$DEPS/lib/libsecp256k1.a" \
        2>"$BUILD/libtool.log" || { cat "$BUILD/libtool.log"; die "libtool merge failed"; }
}

MERGED="$BUILD/libcipherbird_c_merged.a"
if slice_is_fat "$SLICE"; then
    PER_ARCH_MERGED=()
    for arch in $(slice_arches "$SLICE"); do
        build_arch "$arch" "$(arch_prefix "$SLICE" "$arch")" "$BUILD/cmake-$arch" "$BUILD/libcipherbird_c_merged-$arch.a"
        PER_ARCH_MERGED+=("$BUILD/libcipherbird_c_merged-$arch.a")
    done
    log "Lipo-merging $SLICE arches: $(slice_arches "$SLICE")"
    lipo -create "${PER_ARCH_MERGED[@]}" -output "$MERGED"
else
    build_arch "$(slice_arches "$SLICE")" "$(slice_prefix "$SLICE")" "$BUILD/cmake" "$MERGED"
fi

ok "Built $MERGED ($(du -h "$MERGED" | awk '{print $1}'))"
file "$MERGED" | sed 's/^/   /'
