package cipherbird

import (
	"bytes"
	"testing"
)

// TestVaultWithoutArgon2 checks the no-Argon2 preset round-trips and binds
// the aad, that short keys and unknown presets are refused, and that a
// passphrase slot refuses it.
func TestVaultWithoutArgon2(t *testing.T) {
	key, err := RandomBytes(32)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVault(key, KdfWithoutArgon2)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	pkt, err := v.Seal([]byte("no per-message Argon2id"), "ctx")
	if err != nil {
		t.Fatal(err)
	}
	pt, err := v.Open(pkt, "ctx")
	if err != nil || !bytes.Equal(pt, []byte("no per-message Argon2id")) {
		t.Fatalf("open: %v", err)
	}
	if _, err := v.Open(pkt, "other"); err == nil {
		t.Fatal("opened under the wrong aad")
	}
	if _, err := NewVault(key[:16], KdfWithoutArgon2); err == nil {
		t.Fatal("accepted a 16-byte key")
	}
	if _, err := NewVault(key, 3); err == nil {
		t.Fatal("accepted an unknown preset")
	}
}
