//go:build cgo && !cipherbird_shared && !cipherbird_static && !cipherbird_pkgconfig && !((darwin && (amd64 || arm64)) || (linux && (amd64 || arm64)) || (windows && amd64))

package cipherbird

// This file compiles only on a platform with no engine archive in the module.
// The reference below fails the build with a name that says so. Build the
// engine for the platform and link it with `-tags cipherbird_shared`,
// `cipherbird_static` or `cipherbird_pkgconfig`.

func init() {
	_ = cipherbird_has_no_engine_for_this_platform__see_README_Linking
}
