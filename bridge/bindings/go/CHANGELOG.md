# Changelog

All notable changes to the Go module
`github.com/Crdzbird/CipherBird/bridge/bindings/go/v2`. Versions follow the
CipherBird package version; the engine inside has its own version (4.0.0 for
this release) and C ABI version (v4).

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
