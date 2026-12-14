package cipherbird

// The engine's ABI version and the families it was built with.

/*
#include "cipherbird_c.h"
*/
import "C"

// Feature is a set of CIPHERBIRD_FEATURE_* bits, as Features reports them.
type Feature uint32

// The families an engine can be built with.
const (
	FeatureClassic      Feature = C.CIPHERBIRD_FEATURE_CLASSIC
	FeatureBlake3       Feature = C.CIPHERBIRD_FEATURE_BLAKE3
	FeaturePQ           Feature = C.CIPHERBIRD_FEATURE_PQ
	FeatureOpenSSL      Feature = C.CIPHERBIRD_FEATURE_OPENSSL
	FeatureHybrid       Feature = C.CIPHERBIRD_FEATURE_HYBRID
	FeatureBLS          Feature = C.CIPHERBIRD_FEATURE_BLS
	FeatureSecp256k1    Feature = C.CIPHERBIRD_FEATURE_SECP256K1
	FeatureP256         Feature = C.CIPHERBIRD_FEATURE_P256
	FeatureStego        Feature = C.CIPHERBIRD_FEATURE_STEGO
	FeatureMediaEntropy Feature = C.CIPHERBIRD_FEATURE_MEDIA_ENTROPY
	FeatureFIPS         Feature = C.CIPHERBIRD_FEATURE_FIPS
	FeatureTestHooks    Feature = C.CIPHERBIRD_FEATURE_TEST_HOOKS
)

// HeaderABIVersion is the ABI version of the C header this package was
// compiled against.
const HeaderABIVersion uint32 = C.CIPHERBIRD_ABI_VERSION

// ABIVersion returns the engine's C ABI version: the major version in the
// high 16 bits and the minor version in the low 16 bits.
func ABIVersion() uint32 {
	return uint32(C.cipherbird_abi_version())
}

// ABICompatible reports whether the linked engine serves this package: the
// same major version and at least the minor version of its header.
func ABICompatible() bool {
	have := ABIVersion()
	return have>>16 == HeaderABIVersion>>16 && have&0xFFFF >= HeaderABIVersion&0xFFFF
}

// Features returns the families the engine was built with.
func Features() Feature {
	return Feature(C.cipherbird_features())
}

// Has reports whether every family in want is present in f.
func (f Feature) Has(want Feature) bool {
	return f&want == want
}
