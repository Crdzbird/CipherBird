package cipherbird

import (
	"bytes"
	"errors"
	"testing"
)

func trueRandomOrSkip(t *testing.T, n int) []byte {
	t.Helper()
	out, err := TrueRandomBytes(n)
	var quiet *Error
	if errors.As(err, &quiet) && quiet.Status == StatusFailed {
		t.Skipf("this machine has too little timing noise: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestTrueRandomBytes(t *testing.T) {
	if !TrueRandomAvailable() {
		if _, err := TrueRandomBytes(32); err == nil {
			t.Fatal("TrueRandomBytes succeeded where it reports being unavailable")
		}
		return
	}
	a := trueRandomOrSkip(t, 32)
	b := trueRandomOrSkip(t, 48)
	if len(a) != 32 || len(b) != 48 {
		t.Fatalf("lengths %d and %d", len(a), len(b))
	}
	if bytes.Equal(a, b[:32]) {
		t.Fatal("two draws are equal")
	}
}

func TestTrueRandomBytesRefusesBadSizes(t *testing.T) {
	for _, n := range []int{-1, 0, 65537} {
		_, err := TrueRandomBytes(n)
		var ce *Error
		if !errors.As(err, &ce) || ce.Status != StatusArgument {
			t.Fatalf("n=%d: want an argument error, got %v", n, err)
		}
	}
}
