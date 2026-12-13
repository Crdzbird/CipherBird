//go:build !cipherbird_bank

package cipherbird

import (
	"bytes"
	"path/filepath"
	"testing"
)

func TestStegoBytesAgreeWithFiles(t *testing.T) {
	dir := t.TempDir()
	cover := filepath.Join(dir, "cover.ppm")
	out := filepath.Join(dir, "out.ppm")
	writeNoisePPM(t, cover, 128, 128, 0x31)
	coverBytes := mustRead(t, cover)
	payload := []byte("bytes in, bytes out")

	if err := StegoEmbed(cover, payload, out); err != nil {
		t.Fatalf("embed: %v", err)
	}
	carrier, err := StegoEmbedBytes(coverBytes, PpmImage, payload)
	if err != nil {
		t.Fatalf("embed bytes: %v", err)
	}
	if !bytes.Equal(carrier, mustRead(t, out)) {
		t.Fatal("byte carrier differs from the file carrier")
	}
	got, err := StegoExtractBytes(carrier, PpmImage)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("extract bytes: %q %v", got, err)
	}
	if StegoCapacityBytes(coverBytes, PpmImage) != StegoCapacity(cover) {
		t.Fatal("capacity differs")
	}
	fi, err := StegoInspectBytes(coverBytes, PpmImage)
	if err != nil || !fi.Parses || !fi.ExtMatches || fi.Width != 128 || fi.Format != uint8(PpmImage) {
		t.Fatalf("inspect bytes: %+v %v", fi, err)
	}
	d1, _ := StegoContentDigest(cover)
	d2, err := StegoContentDigestBytes(coverBytes)
	if err != nil || !bytes.Equal(d1, d2) {
		t.Fatal("digest differs")
	}
	rep, err := StegoDetectHiddenBytes(carrier, PpmImage)
	if err != nil || !rep.CipherbirdPayload {
		t.Fatalf("detect bytes: %+v %v", rep, err)
	}
}

func TestStegoBytesKeyedAndEncrypted(t *testing.T) {
	dir := t.TempDir()
	cover := filepath.Join(dir, "cover.ppm")
	writeNoisePPM(t, cover, 128, 128, 0x52)
	coverBytes := mustRead(t, cover)
	payload := []byte("keyed")
	key := bytes.Repeat([]byte{0x5a}, 32)
	wrong := bytes.Repeat([]byte{0xa5}, 32)

	keyed, err := StegoEmbedKeyedBytes(coverBytes, PpmImage, payload, key)
	if err != nil {
		t.Fatalf("embed keyed: %v", err)
	}
	if got, err := StegoExtractKeyedBytes(keyed, PpmImage, key); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("extract keyed: %q %v", got, err)
	}
	if _, err := StegoExtractKeyedBytes(keyed, PpmImage, wrong); err == nil {
		t.Fatal("wrong key extracted")
	}
	sealed, err := StegoEmbedEncryptedBytes(coverBytes, PpmImage, payload, key)
	if err != nil {
		t.Fatalf("embed encrypted: %v", err)
	}
	if got, err := StegoExtractDecryptBytes(sealed, PpmImage, key); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("extract decrypt: %q %v", got, err)
	}
	if _, err := StegoExtractDecryptBytes(sealed, PpmImage, wrong); err == nil {
		t.Fatal("wrong key decrypted")
	}
}

func TestStegoBytesBadInput(t *testing.T) {
	junk := []byte{1, 2, 3, 4}
	if _, err := StegoExtractBytes(junk, Unknown); err == nil || err.Error() != "stego: unknown media format" {
		t.Fatalf("unknown format: %v", err)
	}
	if _, err := StegoExtractBytes(junk, PngImage); err == nil {
		t.Fatal("junk extracted")
	}
	if _, err := StegoExtractBytes(nil, PngImage); err == nil {
		t.Fatal("empty input extracted")
	}
	if StegoCapacityBytes(junk, MediaFormat(42)) != 0 {
		t.Fatal("capacity of an unknown format")
	}
	if _, err := StegoInspectBytes(junk, MediaFormat(42)); err == nil {
		t.Fatal("inspect of an unknown format")
	}
	if _, err := StegoDetectHiddenBytes(junk, MediaFormat(42)); err == nil {
		t.Fatal("detect of an unknown format")
	}
}
