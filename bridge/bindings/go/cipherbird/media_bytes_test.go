//go:build !cipherbird_bank

package cipherbird

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestMediaBytesAgreeWithFiles(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "key.ppm")
	writeNoisePPM(t, keyPath, 64, 64, 0xC0FFEE)
	key := mustRead(t, keyPath)

	pkt, err := SealWithBytes(key, "meet at four", "ctx")
	if err != nil {
		t.Fatalf("seal with bytes: %v", err)
	}
	got, err := OpenFromFile(keyPath, pkt, "ctx")
	if err != nil || string(got) != "meet at four" {
		t.Fatalf("open from file: %q %v", got, err)
	}
	filePkt, err := SealFromFile(keyPath, "meet at five", "ctx")
	if err != nil {
		t.Fatalf("seal from file: %v", err)
	}
	got, err = OpenWithBytes(key, filePkt, "ctx")
	if err != nil || string(got) != "meet at five" {
		t.Fatalf("open with bytes: %q %v", got, err)
	}
	if k, err := KeyFromBytes(key); err != nil || len(k) != 32 {
		t.Fatalf("key from bytes: %d %v", len(k), err)
	}
	hb, err := AssessBytesHealth(key, 0)
	if err != nil {
		t.Fatalf("health bytes: %v", err)
	}
	hf, err := AssessFileHealth(keyPath, 0)
	if err != nil || hb.MinEntropyPerByte != hf.MinEntropyPerByte || hb.LongestRun != hf.LongestRun {
		t.Fatalf("health differs: %+v %+v %v", hb, hf, err)
	}

	eb, err := EntropyFromBytes(key, true)
	if err != nil {
		t.Fatalf("entropy from bytes: %v", err)
	}
	defer eb.Close()
	ef, err := EntropyFromFileDeterministic(keyPath)
	if err != nil {
		t.Fatalf("entropy from file: %v", err)
	}
	defer ef.Close()
	kb, _ := eb.SymmetricKey()
	kf, _ := ef.SymmetricKey()
	if len(kb) != 32 || !bytes.Equal(kb, kf) {
		t.Fatal("deterministic keys differ between bytes and file")
	}

	plain := []byte("same bytes, same keys")
	aad := []byte("hdr")
	env, err := SuiteSealWithMedia(plain, key, aad)
	if err != nil {
		t.Fatalf("suite seal with media: %v", err)
	}
	if got, err := SuiteOpenWithFile(env, keyPath, aad); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("suite open with file: %q %v", got, err)
	}
	fileEnv, err := SuiteSealWithFile(plain, keyPath, aad)
	if err != nil {
		t.Fatalf("suite seal with file: %v", err)
	}
	if got, err := SuiteOpenWithMedia(fileEnv, key, aad); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("suite open with media: %q %v", got, err)
	}
}

func TestComposedSealsOnBytes(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "key.ppm")
	coverPath := filepath.Join(dir, "cover.ppm")
	stegoPath := filepath.Join(dir, "stego.ppm")
	writeNoisePPM(t, keyPath, 64, 64, 0xC0FFEE)
	writeNoisePPM(t, coverPath, 128, 128, 0x31)
	key := mustRead(t, keyPath)
	cover := mustRead(t, coverPath)
	plain := []byte("the photo is the key")
	aad := []byte("ctx")

	carrier, err := PhysicalSealBytes(key, plain, aad, cover, PpmImage)
	if err != nil {
		t.Fatalf("physical seal bytes: %v", err)
	}
	if err := os.WriteFile(stegoPath, carrier, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := PhysicalOpen(keyPath, aad, stegoPath); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("physical open from file: %q %v", got, err)
	}
	if got, err := PhysicalOpenBytes(key, aad, carrier, PpmImage); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("physical open bytes: %q %v", got, err)
	}
	if _, err := PhysicalSealBytes(key, plain, aad, cover, MediaFormat(0x42)); err == nil {
		t.Fatal("an unknown format was accepted")
	}

	seed := bytes.Repeat([]byte{0x5a}, 32)
	factor, err := ImageFactorSealBytes(seed, key, plain, nil, cover, PpmImage)
	if err != nil {
		t.Fatalf("image factor seal bytes: %v", err)
	}
	if got, err := ImageFactorOpenBytes(seed, key, nil, factor, PpmImage); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("image factor open bytes: %q %v", got, err)
	}

	kp := HpkeKeygen()
	pk, sk := kp.Public, kp.Secret
	enc, hidden, err := HpkeStegoSealBytes(pk, plain, aad, nil, cover, PpmImage)
	if err != nil || len(enc) == 0 {
		t.Fatalf("hpke stego seal bytes: %d %v", len(enc), err)
	}
	if got, err := HpkeStegoOpenBytes(sk, enc, aad, nil, hidden, PpmImage); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("hpke stego open bytes: %q %v", got, err)
	}
	if _, _, err := HpkeStegoSealBytes(pk, plain, aad, nil, cover, Unknown); err == nil {
		t.Fatal("an unknown format was accepted")
	}
}
