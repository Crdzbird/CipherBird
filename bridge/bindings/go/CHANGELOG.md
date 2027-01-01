# Changelog

All notable changes to the Go module
`github.com/Crdzbird/CipherBird/bridge/bindings/go/v2`. Versions follow the
CipherBird package version; the engine inside has its own version (4.0.0 for
this release) and C ABI version (v4).

## 2.1.0

- New: true random bytes. `TrueRandomBytes(n)` returns bytes made from
  physical noise measured during the call: the processor's timing, checked
  with health tests, extracted with a Toeplitz matrix and mixed with the
  system generator, so the result is never weaker than the ordinary random
  bytes. It takes about 2 ms plus 1 ms per 32 bytes, so use it for keys and
  seeds. `TrueRandomAvailable()` says whether the platform can do it; the web cannot.
  `docs/TRUE_RANDOM.md` explains what is measured and what is proven.
- Faster encryption of small messages on Apple and Android, where the nonce
  is now drawn without a kernel call: AES-256-GCM on 64 bytes takes 0.35 us
  instead of 1.39 us on an M3 Max.
- Tokens (PASETO v4.local and cb1) draw every nonce fresh from the system, so
  two copies of one server snapshot cannot issue tokens with the same nonce.
- Engine 4.1.0: two new functions in the C ABI, none changed or removed.


## 2.0.3

- Windows: the engine archive itself links with older MinGW-w64 toolchains. It
  no longer needs `memset_explicit`, which 2.0.1 supplied from a C file in the
  package; that file is gone.
- No changes in the API.

## 2.0.1

The first tagged release.

- The module ships the engine: a static archive for macOS arm64 and amd64,
  Linux arm64 and amd64, and Windows amd64, each with build provenance.
  `go get` and `go build` are enough, and programs need no CipherBird library
  at run time.
- Windows is supported for the first time, with MinGW-w64 GCC.
- The default build links the engine in the module. A build of the repository
  is linked with `-tags cipherbird_shared`, which was the default before. The
  `cipherbird_vendored` tag is gone, because it is now the default.
- Go 1.24 or later is required.
