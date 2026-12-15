//go:build !cipherbird_bank

package cipherbird

/*
#include "cipherbird_c.h"
*/
import "C"

// MediaFormat names a carrier's container for the byte steganography
// functions. The values are the engine's wire values.
type MediaFormat uint8

// The media formats the engine reads and writes.
const (
	PpmImage  MediaFormat = 0
	WavAudio  MediaFormat = 1
	CrvfVideo MediaFormat = 2
	BmpImage  MediaFormat = 3
	PngImage  MediaFormat = 4
	FlacAudio MediaFormat = 5
	AviVideo  MediaFormat = 6
	GifImage  MediaFormat = 7
	JpegImage MediaFormat = 8
	Mp3Audio  MediaFormat = 9
	Mp4Video  MediaFormat = 10
	Unknown   MediaFormat = 0xFF
)

// StegoEmbedBytes hides payload in cover and returns the carrier bytes. The
// engine reads and writes memory only; nothing reaches the disk. A GIF cover
// yields a PNG carrier and a FLAC cover a WAV carrier, as with StegoEmbed.
func StegoEmbedBytes(cover []byte, format MediaFormat, payload []byte) ([]byte, error) {
	return callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_stego_embed_bytes(
			u8(cover), C.size_t(len(cover)), C.uint8_t(format),
			u8(payload), C.size_t(len(payload)), out)
	})
}

// StegoExtractBytes retrieves the payload hidden in a carrier held in memory.
func StegoExtractBytes(stego []byte, format MediaFormat) ([]byte, error) {
	return callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_stego_extract_bytes(
			u8(stego), C.size_t(len(stego)), C.uint8_t(format), out)
	})
}

// StegoCapacityBytes returns the payload capacity of cover in bytes, or 0
// when the cover cannot be read as format.
func StegoCapacityBytes(cover []byte, format MediaFormat) int {
	var n C.size_t
	if call(func() C.CryptoStatus {
		return C.cipherbird_stego_capacity_bytes(u8(cover), C.size_t(len(cover)), C.uint8_t(format), &n)
	}) != nil {
		return 0
	}
	return int(n)
}

// StegoEmbedKeyedBytes is StegoEmbedKeyed on bytes.
func StegoEmbedKeyedBytes(cover []byte, format MediaFormat, payload, key []byte) ([]byte, error) {
	return callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_stego_embed_keyed_bytes(
			u8(cover), C.size_t(len(cover)), C.uint8_t(format),
			u8(payload), C.size_t(len(payload)), u8(key), C.size_t(len(key)), out)
	})
}

// StegoExtractKeyedBytes is StegoExtractKeyed on bytes. A wrong key fails.
func StegoExtractKeyedBytes(stego []byte, format MediaFormat, key []byte) ([]byte, error) {
	return callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_stego_extract_keyed_bytes(
			u8(stego), C.size_t(len(stego)), C.uint8_t(format), u8(key), C.size_t(len(key)), out)
	})
}

// StegoEmbedEncryptedBytes is StegoEmbedEncrypted on bytes.
func StegoEmbedEncryptedBytes(cover []byte, format MediaFormat, plaintext, masterKey []byte) ([]byte, error) {
	return callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_stego_embed_encrypted_bytes(
			u8(cover), C.size_t(len(cover)), C.uint8_t(format),
			u8(plaintext), C.size_t(len(plaintext)), u8(masterKey), C.size_t(len(masterKey)), out)
	})
}

// StegoExtractDecryptBytes is StegoExtractDecrypt on bytes. A wrong key or a
// tampered carrier fails.
func StegoExtractDecryptBytes(stego []byte, format MediaFormat, masterKey []byte) ([]byte, error) {
	return callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_stego_extract_decrypt_bytes(
			u8(stego), C.size_t(len(stego)), C.uint8_t(format), u8(masterKey), C.size_t(len(masterKey)), out)
	})
}

// StegoInspectBytes is StegoInspect on bytes; ExtMatches reports whether the
// content is of the claimed format.
func StegoInspectBytes(media []byte, format MediaFormat) (FileInspection, error) {
	return inspect(func(out *C.CryptoFileInspection) C.CryptoStatus {
		return C.cipherbird_stego_inspect_bytes(u8(media), C.size_t(len(media)), C.uint8_t(format), out)
	})
}

// StegoContentDigestBytes is StegoContentDigest on bytes.
func StegoContentDigestBytes(media []byte) ([]byte, error) {
	return callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_stego_content_digest_bytes(u8(media), C.size_t(len(media)), out)
	})
}

// StegoDetectHiddenBytes is StegoDetectHidden on bytes.
func StegoDetectHiddenBytes(media []byte, format MediaFormat) (HiddenDataReport, error) {
	return detectHidden(func(out *C.CryptoHiddenDataReport) C.CryptoStatus {
		return C.cipherbird_stego_detect_hidden_bytes(u8(media), C.size_t(len(media)), C.uint8_t(format), out)
	})
}
