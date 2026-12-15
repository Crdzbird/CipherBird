#!/usr/bin/env bash
# Build the desktop macOS libcipherbird_c.dylib from the same pinned,
# hash-verified dependency set the iOS and Android engines use, so every
# shipped slice carries one version of libsodium, OpenSSL (trimmed, no-dso),
# liboqs (minimal), blst and libsecp256k1.
#
#   build_dylib.sh [--with-static]
#
# The architecture is arm64, or x86_64 for Intel Macs with
# CIPHERBIRD_MACOS_ARCH=x86_64. With --with-static it also merges the same
# objects and dependencies into the static archive libcipherbird_c.a, then
# links tests/static/static_link_check.c against it alone and runs it.
# Output: build/desktop[-x86_64][-core]/libcipherbird_c.dylib (and .a)
set -euo pipefail
source "$( cd "$( dirname "${BASH_SOURCE[0]}" )/../ios/lib" && pwd )/common.sh"
SLICE=macosx
DEPS="$(slice_prefix "$SLICE")"
for dep in libsodium blake3 secp256k1 blst openssl liboqs; do
    "$REPO_ROOT/scripts/ios/deps/build_$dep.sh" "$SLICE"
done
for lib in libsodium libblake3 liboqs libcrypto libblst libsecp256k1; do
    [[ -f "$DEPS/lib/$lib.a" ]] || die "missing $DEPS/lib/$lib.a"
done
ARCH="$(slice_arches "$SLICE")"
ARCH_SUFFIX=""
[[ "$ARCH" == arm64 ]] || ARCH_SUFFIX="-$ARCH"
OUT="$REPO_ROOT/build/desktop$ARCH_SUFFIX$PROFILE_SUFFIX"
mkdir -p "$OUT"
source "$REPO_ROOT/scripts/lib/bridge.sh"
log "Compiling the C ABI bridge"
compile_bridge "$OUT/obj" $(arch_clangxx "$SLICE" "$ARCH") -std=c++20 -Os \
    $FEATURE_DEFS -DCIPHERBIRD_BUILD_SHARED \
    -I "$REPO_ROOT/include" -I "$DEPS/include" \
    || die "compiling the C ABI bridge failed"
log "Linking libcipherbird_c.dylib against the pinned macosx dependency set"
# The link keeps -Os: Apple's clang driver passes it on to ld, and the
# Engines run measured the dylib 183 KB larger when the link went without it.
$(arch_clangxx "$SLICE" "$ARCH") -std=c++20 -Os -dynamiclib \
    -install_name "@rpath/libcipherbird_c.dylib" \
    "${BRIDGE_OBJECTS[@]}" \
    "$DEPS/lib/libsodium.a" "$DEPS/lib/libblake3.a" "$DEPS/lib/liboqs.a" \
    "$DEPS/lib/libcrypto.a" "$DEPS/lib/libblst.a" "$DEPS/lib/libsecp256k1.a" \
    -framework Security -framework Foundation \
    -Wl,-exported_symbols_list,"$REPO_ROOT/bridge/exported_symbols.txt" -Wl,-dead_strip -Wl,-x \
    -o "$OUT/libcipherbird_c.dylib" > "$OUT/link.log" 2>&1 \
    || { cat "$OUT/link.log"; die "desktop dylib link failed"; }
if grep -q "built for newer" "$OUT/link.log"; then
    grep "built for newer" "$OUT/link.log" | head -5
    die "a dependency object targets a newer macOS than the dylib's $(slice_min_version "$SLICE")"
fi
EXTERNAL="$(otool -L "$OUT/libcipherbird_c.dylib" | tail -n +2 | grep -vE '/usr/lib/|/System/|@rpath/libcipherbird_c.dylib' || true)"
[[ -z "$EXTERNAL" ]] || die "desktop dylib links external libraries: $EXTERNAL"
SYMS="$(nm -gU "$OUT/libcipherbird_c.dylib" | grep -c ' T _cipherbird_')"
FOREIGN="$(nm -gU "$OUT/libcipherbird_c.dylib" | awk '{print $3}' | grep -v '^_cipherbird_' || true)"
[[ -z "$FOREIGN" ]] || die "desktop dylib exports more than the C ABI: $(echo "$FOREIGN" | head -5 | tr '\n' ' ')"
HDR="$(grep '^CRYPTO_API' "$REPO_ROOT/bridge/cipherbird_c.h" | grep -vc _for_testing)"
[[ "$SYMS" == "$HDR" ]] || die "symbol count $SYMS does not match header $HDR"
ok "Built $OUT/libcipherbird_c.dylib ($SYMS symbols, $(du -h "$OUT/libcipherbird_c.dylib" | cut -f1))"

[[ "${1:-}" == "--with-static" ]] || exit 0
ARCHIVE="$OUT/libcipherbird_c.a"
rm -f "$ARCHIVE"
log "Merging the static archive libcipherbird_c.a"
libtool -static -no_warning_for_no_symbols -o "$ARCHIVE" "${BRIDGE_OBJECTS[@]}" \
    "$DEPS/lib/libsodium.a" "$DEPS/lib/libblake3.a" "$DEPS/lib/liboqs.a" \
    "$DEPS/lib/libcrypto.a" "$DEPS/lib/libblst.a" "$DEPS/lib/libsecp256k1.a" \
    || die "merging the static archive failed"
strip -S "$ARCHIVE" 2> /dev/null
ranlib "$ARCHIVE" 2> /dev/null
ASYMS="$(nm -g "$ARCHIVE" 2> /dev/null | grep -c ' T _cipherbird_' || true)"
[[ "$ASYMS" == "$HDR" ]] || die "archive defines $ASYMS C ABI functions, header has $HDR"
$(arch_clang "$SLICE" "$ARCH") -O2 -I "$REPO_ROOT/bridge" "$REPO_ROOT/tests/static/static_link_check.c" "$ARCHIVE" \
    -lc++ -framework Security -framework Foundation -o "$OUT/static_link_check" \
    || die "linking the static archive check failed"
if arch "-$ARCH" /usr/bin/true 2> /dev/null; then
    arch "-$ARCH" "$OUT/static_link_check" || die "the static archive check failed"
else
    warn "this Mac cannot run $ARCH code, so the static archive check was linked but not run"
fi
ok "Built $ARCHIVE ($ASYMS functions, $(du -h "$ARCHIVE" | cut -f1))"
