//go:build !cipherbird_pkgconfig && !cipherbird_static && !cipherbird_vendored

package cipherbird

// Default linking configuration.
//
// This is used unless you build with the `cipherbird_pkgconfig` tag. It assumes
// the in-repository layout: the C header lives in `bridge/cipherbird_c.h` and the
// compiled shared library in `build/release/` (relative to the repo root). This
// is what `make` / the monorepo examples use.
//
// Consuming this package from OUTSIDE the repository (via `go get`)?
// Neither the header (bridge/cipherbird_c.h, outside the module directory)
// nor the prebuilt library ships in the module. Point cgo at both with
// environment variables; cgo adds them to the flags below, whose paths do not
// exist outside the repository:
//
//	export CGO_CFLAGS="-I/opt/cipherbird/include"
//	export CGO_LDFLAGS="-L/opt/cipherbird/lib"
//	go build ./...
//
// The shared library's install name is `@rpath/libcipherbird_c.<ver>.dylib`, so
// the LDFLAGS below also bake an absolute -rpath to the in-repo build/release
// directory. ${SRCDIR} expands at build time, making the rpath absolute, so dev
// binaries that import this package run with NO DYLD_LIBRARY_PATH/LD_LIBRARY_PATH,
// matching the side-by-side checkout a `replace` directive already assumes.
// (This rpath is a dev convenience baked into the build machine's absolute path;
// it is not meant for distribution. Installed/redistributable builds should use
// `-tags cipherbird_pkgconfig`, see cgo_pkgconfig.go.)
//
// Consuming this package from OUTSIDE the side-by-side layout? The baked rpath
// won't point at your library, so set the loader path at run time:
//
//	export DYLD_LIBRARY_PATH=/opt/cipherbird/lib    # macOS
//	export LD_LIBRARY_PATH=/opt/cipherbird/lib      # Linux

/*
#cgo CFLAGS: -I${SRCDIR}/../../../
#cgo LDFLAGS: -L${SRCDIR}/../../../../build/release -lcipherbird_c -Wl,-rpath,${SRCDIR}/../../../../build/release
*/
import "C"
