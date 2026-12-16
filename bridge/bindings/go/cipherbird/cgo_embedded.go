//go:build !cipherbird_shared && !cipherbird_static && !cipherbird_pkgconfig && ((darwin && (amd64 || arm64)) || (linux && (amd64 || arm64)) || (windows && amd64))

package cipherbird

// Default linking: the static engine archive of the target platform, which
// ships in this directory. Nothing has to be built, installed or configured,
// and the program carries no CipherBird shared library.
//
// The archives are the attested builds of the Engines workflow
// (scripts/release/go_engines.py copies them here) and hold the C ABI with
// libsodium, BLAKE3, liboqs, OpenSSL libcrypto, blst and libsecp256k1. They
// sit next to the Go files because `go mod vendor` copies only the
// directories of packages.
//
// macOS and Linux link the C++ runtime of the system. On Windows it is linked
// statically, so the program needs no MinGW DLL.

/*
#cgo windows CFLAGS: -DCIPHERBIRD_STATIC
#cgo darwin,amd64 LDFLAGS: ${SRCDIR}/libcipherbird_c_darwin_amd64.a
#cgo darwin,arm64 LDFLAGS: ${SRCDIR}/libcipherbird_c_darwin_arm64.a
#cgo linux,amd64 LDFLAGS: ${SRCDIR}/libcipherbird_c_linux_amd64.a
#cgo linux,arm64 LDFLAGS: ${SRCDIR}/libcipherbird_c_linux_arm64.a
#cgo windows,amd64 LDFLAGS: ${SRCDIR}/libcipherbird_c_windows_amd64.a
#cgo darwin LDFLAGS: -lc++
#cgo linux LDFLAGS: -lstdc++ -lm -lpthread -ldl
#cgo windows LDFLAGS: -static -lstdc++ -lws2_32 -lcrypt32 -ladvapi32 -luser32
*/
import "C"
