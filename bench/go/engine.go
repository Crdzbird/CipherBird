package main

/*
#include <dlfcn.h>
#include <stddef.h>

static const char* cb_engine_image(void) {
	Dl_info info;
	void* sym = dlsym(RTLD_DEFAULT, "cipherbird_version");
	if (sym == NULL || dladdr(sym, &info) == 0) return NULL;
	return info.dli_fname;
}
*/
import "C"

import (
	"path/filepath"

	"github.com/Crdzbird/CipherBird/bridge/bindings/go/v2/cipherbird"
)

// CheckEngine initialises the engine and stops the run unless the image the
// loader mapped is the engine the caller named, so every number in the file
// comes from that engine and not from a stray build on the search path.
func CheckEngine(want string) string {
	must(cipherbird.Init(), "cipherbird.Init")
	mustTrue(cipherbird.ABICompatible(), "engine ABI matches the binding's header")
	p := C.cb_engine_image()
	if p == nil {
		fail("cannot locate the loaded engine image")
	}
	got := C.GoString(p)
	gotReal, err := filepath.EvalSymlinks(got)
	must(err, "resolve the loaded engine path")
	wantReal, err := filepath.EvalSymlinks(want)
	must(err, "resolve CIPHERBIRD_LIBRARY")
	if gotReal != wantReal {
		fail("loaded engine %s, expected %s", gotReal, wantReal)
	}
	return wantReal
}
