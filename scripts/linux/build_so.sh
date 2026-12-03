#!/usr/bin/env bash
# Build the Linux desktop engine, libcipherbird.so, for the host architecture
# (x86_64 or aarch64) from the pinned dependency set of build_deps.sh, through
# the root CMake bridge target (RELRO, noexecstack, cipherbird_* exports only).
# libstdc++ and libgcc are linked statically, so the library needs only glibc.
# Build on the oldest distribution the apps must run on: the result requires
# the glibc of the build host or newer (CI builds on Ubuntu 22.04, glibc 2.35).
#
# Prereqs (Debian/Ubuntu): apt-get install -y build-essential cmake ninja-build
#   autoconf automake libtool pkg-config git curl perl
# Output: build/linux/<x64|arm64>/libcipherbird.so
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
case "$(uname -m)" in
    x86_64) ARCH=x86_64; SLOT=x64 ;;
    aarch64|arm64) ARCH=aarch64; SLOT=arm64 ;;
    *) echo "ERROR: unsupported Linux architecture $(uname -m)" >&2; exit 1 ;;
esac
DEPS="$REPO_ROOT/third_party/linux/$ARCH"
BUILD="$REPO_ROOT/build/linux/$SLOT"
JOBS="$(nproc 2>/dev/null || echo 4)"

bash "$REPO_ROOT/scripts/linux/build_deps.sh" > /dev/null
rm -rf "$BUILD/cmake"; mkdir -p "$BUILD"
cmake -S "$REPO_ROOT" -B "$BUILD/cmake" -G Ninja -DCMAKE_BUILD_TYPE=Release \
    -DCIPHERBIRD_DEPS_ROOT="$DEPS" -DCIPHERBIRD_BUILD_EXAMPLE=OFF -DCIPHERBIRD_BUILD_TESTS=OFF \
    -DCIPHERBIRD_BUILD_SHOWCASES=OFF \
    "-DCMAKE_SHARED_LINKER_FLAGS=-static-libstdc++ -static-libgcc" \
    > "$BUILD/cmake.log" 2>&1 || { tail -60 "$BUILD/cmake.log"; exit 1; }
cmake --build "$BUILD/cmake" --target cipherbird_c -j"$JOBS" > "$BUILD/build.log" 2>&1 \
    || { tail -60 "$BUILD/build.log"; exit 1; }

SO="$BUILD/libcipherbird.so"
cp -L "$BUILD/cmake/libcipherbird_c.so" "$SO"
strip --strip-unneeded "$SO"

NEEDED="$(readelf -d "$SO" | awk '/NEEDED/ {gsub(/[\[\]]/, "", $5); print $5}')"
EXTERNAL="$(echo "$NEEDED" | grep -vE '^(libc|libm|libpthread|libdl|ld-linux-[a-z0-9-]+|ld-linux)\.so(\.[0-9]+)?$' || true)"
[[ -z "$EXTERNAL" ]] || { echo "ERROR: libcipherbird.so needs libraries beyond glibc: $EXTERNAL" >&2; exit 1; }
SYMS="$(nm -D --defined-only "$SO" | grep -c ' T cipherbird_')"
HDR="$(grep '^CRYPTO_API' "$REPO_ROOT/bridge/cipherbird_c.h" | grep -vc _for_testing)"
[[ "$SYMS" == "$HDR" ]] || { echo "ERROR: export count $SYMS does not match header $HDR" >&2; exit 1; }
GLIBC="$(objdump -T "$SO" | grep -oE 'GLIBC_[0-9.]+' | sort -t. -k1,1 -k2,2n -k3,3n -u | tail -1)"
echo "needed: $(echo "$NEEDED" | tr '\n' ' ')"
echo "newest glibc symbol: $GLIBC"
echo "Built $SO ($SYMS exports, $(du -h "$SO" | cut -f1))"
