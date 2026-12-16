//go:build cipherbird_shared && !cipherbird_static

package cipherbird

// Links the shared library of a local build, selected with
// `-tags cipherbird_shared`. The repository's own tests and tools use it, so
// they exercise the engine that was just built.
//
// The library is looked for in build/release of the repository this module is
// checked out in, and an absolute rpath to that folder is recorded, so a
// program built here runs with no DYLD_LIBRARY_PATH or LD_LIBRARY_PATH.
// To link another build, name its folder in CGO_LDFLAGS:
//
//	export CGO_LDFLAGS="-L/opt/cipherbird/lib -Wl,-rpath,/opt/cipherbird/lib"
//	go build -tags cipherbird_shared ./...

/*
#cgo LDFLAGS: -L${SRCDIR}/../../../../build/release -lcipherbird_c -Wl,-rpath,${SRCDIR}/../../../../build/release
*/
import "C"
