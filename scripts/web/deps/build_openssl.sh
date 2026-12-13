#!/usr/bin/env bash
_SDIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
source "$_SDIR/../lib/common.sh"
# Constant-time C AES: without assembly OpenSSL otherwise uses table lookups
# indexed by key-dependent bytes, which leak through cache timing.
# shellcheck disable=SC2207
OPTIONS=(linux-generic32 no-asm no-threads no-shared no-dso no-hw no-engine
    no-tests no-apps no-docs no-sock no-zlib no-ssl3 no-ssl3-method no-weak-ssl-ciphers
    no-stdio no-ui-console -DOPENSSL_AES_CONST_TIME $(bash "$REPO_ROOT/scripts/lib/openssl_trim.sh" device))
RECORD="openssl-$OPENSSL_VERSION emscripten-$EMSCRIPTEN_VERSION ${OPTIONS[*]}"
if [[ -f "$PREFIX/.openssl.built" && "$(cat "$PREFIX/.openssl.built")" == "$RECORD" ]]; then ok "openssl already built"; exit 0; fi
log "Building OpenSSL $OPENSSL_VERSION libcrypto for wasm32 (no sockets, no threads, no dso)"
ARCHIVE="$(fetch_tarball "https://www.openssl.org/source/openssl-${OPENSSL_VERSION}.tar.gz" "openssl-${OPENSSL_VERSION}.tar.gz")"
WORK="$BUILD_ROOT/deps/openssl"
extract_fresh "$ARCHIVE" "$WORK/src"
(
    cd "$WORK/src"
    emconfigure ./Configure "${OPTIONS[@]}" \
        --prefix="$WORK/install" > "$WORK/configure.log" 2>&1 \
        || { tail -40 "$WORK/configure.log"; die "configure failed"; }
    sed -i.bak 's|^CROSS_COMPILE=.*$|CROSS_COMPILE=|' Makefile
    emmake make -j"$JOBS" build_libs > "$WORK/make.log" 2>&1 || { tail -80 "$WORK/make.log"; die "build failed"; }
    emmake make install_dev > "$WORK/install.log" 2>&1
)
cp "$WORK/install/lib/libcrypto.a" "$PREFIX/lib/"
cp -R "$WORK/install/include/"* "$PREFIX/include/"
printf '%s\n' "$RECORD" > "$PREFIX/.openssl.built"
ok "openssl installed to $PREFIX"
