package cipherbird

import (
	"bytes"
	"testing"
)

func TestDrbgHandle(t *testing.T) {
	seed := bytes.Repeat([]byte{0x01}, 32)
	d1, err := NewDrbg(seed, nil, []byte("beacon"))
	if err != nil {
		t.Fatalf("instantiate: %v", err)
	}
	defer d1.Close()
	a, _ := d1.Generate(64, nil)
	b, _ := d1.Generate(64, nil)
	if bytes.Equal(a, b) {
		t.Fatal("successive DRBG blocks must differ")
	}
	// Same seed+perso reproduces the stream.
	d2, _ := NewDrbg(seed, nil, []byte("beacon"))
	defer d2.Close()
	a2, _ := d2.Generate(64, nil)
	if !bytes.Equal(a, a2) {
		t.Fatal("same seed must reproduce the first block")
	}
	// Too-little entropy is rejected.
	if _, err := NewDrbg([]byte{1, 2, 3}, nil, nil); err == nil {
		t.Fatal("expected short-entropy instantiate to fail")
	}
}

func TestFortunaHandle(t *testing.T) {
	f := NewFortuna()
	defer f.Close()
	if _, err := f.Generate(32); err == nil {
		t.Fatal("expected unseeded generate to fail")
	}
	for i := 0; i < 40; i++ {
		f.AddEntropy(byte(i&7), bytes.Repeat([]byte{byte(i)}, 16))
	}
	f.Reseed()
	if f.ReseedCount() < 1 {
		t.Fatal("reseed count should advance")
	}
	out, err := f.Generate(64)
	if err != nil || len(out) != 64 {
		t.Fatalf("generate: %v len=%d", err, len(out))
	}
}
