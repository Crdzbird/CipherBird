package cipherbird

import (
	"fmt"
	"testing"
)

func TestEngineVersionAndFeatures(t *testing.T) {
	if err := Init(); err != nil {
		t.Fatal(err)
	}
	v := ABIVersion()
	if want := fmt.Sprintf("%d.%d.", v>>16, v&0xFFFF); len(Version()) < len(want) || Version()[:len(want)] != want {
		t.Fatalf("ABI version %#x does not match version %q", v, Version())
	}
	if !ABICompatible() {
		t.Fatalf("engine ABI %#x is not compatible with header ABI %#x", v, HeaderABIVersion)
	}
	f := Features()
	if !f.Has(FeatureClassic) {
		t.Fatalf("features %#x lack the classic families", uint32(f))
	}
	if f.Has(FeatureTestHooks) {
		t.Fatalf("a shipped engine reports test hooks")
	}
	if f.Has(FeatureP256) != P256Available() {
		t.Fatalf("P-256 feature bit disagrees with P256Available")
	}
}
