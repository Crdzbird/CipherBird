//go:build cipherbird_static

package cipherbird

// Links the static archive of a local build, build/static/libcipherbird_c.a,
// selected with `-tags cipherbird_static`. Build it first:
//
//	scripts/build_static_archive.sh
//	go build -tags cipherbird_static ./...
//
// The Engines workflow uses this tag to test a new archive before it is
// copied into the module.

/*
#cgo darwin LDFLAGS: ${SRCDIR}/../../../../build/static/libcipherbird_c.a -lc++
#cgo linux LDFLAGS: ${SRCDIR}/../../../../build/static/libcipherbird_c.a -lstdc++ -lm -lpthread -ldl
*/
import "C"
