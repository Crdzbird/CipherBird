package main

import (
	"runtime"
	"runtime/debug"

	"github.com/Crdzbird/CipherBird/bridge/bindings/go/v2/cipherbird"
)

const (
	libCipherbird = "cipherbird"
	libStdlib     = "go stdlib"
	libXCrypto    = "golang.org/x/crypto"
	libCircl      = "circl"
	libBlake3     = "zeebo/blake3"
	libSecp256k1  = "decred secp256k1"
	libStdStack   = "go stdlib + x/crypto"
)

var modulePaths = map[string]string{
	libXCrypto:   "golang.org/x/crypto",
	libCircl:     "github.com/cloudflare/circl",
	libBlake3:    "github.com/zeebo/blake3",
	libSecp256k1: "github.com/decred/dcrd/dcrec/secp256k1/v4",
}

// Versions reads the version of every compared library from the running
// binary: the engine reports its own, the Go toolchain its release, and the
// modules come from the build information the linker embedded.
func Versions() map[string]string {
	v := map[string]string{
		libCipherbird: "engine " + cipherbird.Version(),
		libStdlib:     runtime.Version(),
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		fail("no build information in the binary")
	}
	deps := map[string]string{}
	for _, d := range info.Deps {
		deps[d.Path] = d.Version
	}
	for lib, path := range modulePaths {
		ver, found := deps[path]
		if !found {
			fail("module %s is not linked into the binary", path)
		}
		v[lib] = ver
	}
	v[libStdStack] = v[libStdlib] + " with x/crypto " + v[libXCrypto]
	return v
}
