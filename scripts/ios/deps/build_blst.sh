#!/usr/bin/env bash
# Cross-compile blst (BLS12-381) for one slice.
# blst's own build.sh only takes flags, so we invoke cc directly with its
# assembly + server.c sources, per-arch, then lipo-merge.
# Usage: build_blst.sh <slice>

set -euo pipefail
SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
source "$SCRIPT_DIR/../lib/common.sh"

SLICE="${1:-}"
[[ -z "$SLICE" ]] && die "Usage: $0 <iphoneos|iphonesimulator|macosx|watchos|watchsimulator>"

if is_built "$SLICE" "blst"; then
    ok "blst already built for $SLICE"
    exit 0
fi

log "Building blst for $SLICE"

BLST_SRC="$SRC_DIR/blst"
fetch_blst_pinned "$BLST_SRC" || die "could not fetch blst $BLST_TAG"

PREFIX="$(slice_prefix "$SLICE")"
WORK_BASE="$BUILD_ROOT/deps/blst/$SLICE"
ARCHES=($(slice_arches "$SLICE"))

# blst_arch_flags <arch>
# arm64_32 (watchOS, 32-bit pointers) cannot use blst's aarch64 assembly: its
# prologues size stack slots by __SIZEOF_POINTER__, which is 4 there, so the
# 8-byte register saves overlap. Its portable C path for 64-bit limbs does not
# compile either (no 128-bit llimb_t). Hiding __aarch64__ from blst selects its
# 32-bit portable C path, the one it uses on every 32-bit platform (Android
# armeabi-v7a, wasm32). The public blst.h is unchanged and keeps 64-bit limb
# arrays, which have the same little-endian layout as the 32-bit ones.
blst_arch_flags() {
    if [[ "$1" == "arm64_32" ]]; then
        echo "-U__aarch64__ -D__BLST_NO_ASM__"
    fi
}

for arch in "${ARCHES[@]}"; do
    work="$WORK_BASE/$arch"
    rm -rf "$work"
    mkdir -p "$work"
    cd "$work"

    cc_cmd="$(arch_clang "$SLICE" "$arch")"
    log "blst: compiling for $SLICE/$arch"

    # Compile the two source files that blst's own build.sh uses:
    #   build/assembly.S  — handwritten asm, pre-generated
    #   src/server.c      — all C routines
    # -D__BLST_PORTABLE__ disables adx/bmi2 intrinsics not available on iOS/arm64.
    CFLAGS_COMMON="-O2 -fPIC -fno-builtin -D__BLST_PORTABLE__ $(blst_arch_flags "$arch")"

    $cc_cmd $CFLAGS_COMMON -c "$BLST_SRC/build/assembly.S" -o "$work/assembly.o" \
        > "$work/asm.log" 2>&1 || { tail -30 "$work/asm.log"; die "blst asm failed"; }
    $cc_cmd $CFLAGS_COMMON -c "$BLST_SRC/src/server.c" -o "$work/server.o" \
        -I"$BLST_SRC/bindings" \
        > "$work/c.log" 2>&1 || { tail -30 "$work/c.log"; die "blst C build failed"; }

    ar rcs "$work/libblst.a" "$work/assembly.o" "$work/server.o"

    mkdir -p "$work/include/blst"
    cp "$BLST_SRC/bindings/blst.h" "$BLST_SRC/bindings/blst_aux.h" "$work/include/blst/"
    install_arch_build "$SLICE" "$arch" "$work/libblst.a" "$work/include"
done

mark_built "$SLICE" "blst"
ok "blst installed to $PREFIX"
