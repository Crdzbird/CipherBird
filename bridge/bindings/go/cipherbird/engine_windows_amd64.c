//go:build !cipherbird_shared && !cipherbird_static && !cipherbird_pkgconfig

#include <stddef.h>

/* The engine archive is built with a current mingw-w64 and uses its
 * memset_explicit (C23). Older toolchains have none, so the package brings its
 * own; the linker then takes nothing from a toolchain that does. The volatile
 * writes keep the compiler from dropping the wipe. */
void *memset_explicit(void *s, int c, size_t n) {
    volatile unsigned char *p = s;
    while (n--) *p++ = (unsigned char)c;
    return s;
}
