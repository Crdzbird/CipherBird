//go:build cipherbird_pkgconfig && !cipherbird_static && !cipherbird_shared

package cipherbird

// Links an installed shared library through pkg-config, selected with
// `-tags cipherbird_pkgconfig`. It needs a cipherbird_c.pc on PKG_CONFIG_PATH;
// cipherbird_c.pc.in next to this file is the template.
//
//	go build -tags cipherbird_pkgconfig ./...

/*
#cgo pkg-config: cipherbird_c
*/
import "C"
