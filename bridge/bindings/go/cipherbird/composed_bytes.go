//go:build !cipherbird_bank

package cipherbird

/*
#include "cipherbird_c.h"
*/
import "C"

// PhysicalSealBytes is PhysicalSeal with the key media and the cover held in
// memory; it returns the carrier. The same key media bytes as a file give
// the same keys, so either form opens the other's carrier.
func PhysicalSealBytes(keyMedia, plaintext, aad, cover []byte, coverFormat MediaFormat) ([]byte, error) {
	return callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_physical_seal_bytes(
			u8(keyMedia), C.size_t(len(keyMedia)),
			u8(plaintext), C.size_t(len(plaintext)),
			u8(aad), C.size_t(len(aad)),
			u8(cover), C.size_t(len(cover)), C.uint8_t(coverFormat), out)
	})
}

// PhysicalOpenBytes is PhysicalOpen with the key media and the carrier held
// in memory.
func PhysicalOpenBytes(keyMedia, aad, stego []byte, stegoFormat MediaFormat) ([]byte, error) {
	return callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_physical_open_bytes(
			u8(keyMedia), C.size_t(len(keyMedia)),
			u8(aad), C.size_t(len(aad)),
			u8(stego), C.size_t(len(stego)), C.uint8_t(stegoFormat), out)
	})
}

// ImageFactorSealBytes is ImageFactorSeal with the reference image and the
// cover held in memory; it returns the carrier.
func ImageFactorSealBytes(oprfSecretSeed, referenceImage, plaintext, aad, cover []byte, coverFormat MediaFormat) ([]byte, error) {
	return callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_image_factor_seal_bytes(
			u8(oprfSecretSeed), C.size_t(len(oprfSecretSeed)),
			u8(referenceImage), C.size_t(len(referenceImage)),
			u8(plaintext), C.size_t(len(plaintext)),
			u8(aad), C.size_t(len(aad)),
			u8(cover), C.size_t(len(cover)), C.uint8_t(coverFormat), out)
	})
}

// ImageFactorOpenBytes is ImageFactorOpen with the reference image and the
// carrier held in memory.
func ImageFactorOpenBytes(oprfSecretSeed, referenceImage, aad, stego []byte, stegoFormat MediaFormat) ([]byte, error) {
	return callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_image_factor_open_bytes(
			u8(oprfSecretSeed), C.size_t(len(oprfSecretSeed)),
			u8(referenceImage), C.size_t(len(referenceImage)),
			u8(aad), C.size_t(len(aad)),
			u8(stego), C.size_t(len(stego)), C.uint8_t(stegoFormat), out)
	})
}

// HpkeStegoSealBytes is HpkeStegoSeal with the cover held in memory. It
// returns the public encapsulation to send with the carrier, and the carrier.
func HpkeStegoSealBytes(pkR, plaintext, aad, info, cover []byte, coverFormat MediaFormat) (enc, carrier []byte, err error) {
	var cenc C.CryptoBuffer
	carrier, err = callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_hpke_stego_seal_bytes(
			u8(pkR), C.size_t(len(pkR)),
			u8(plaintext), C.size_t(len(plaintext)),
			u8(aad), C.size_t(len(aad)),
			u8(info), C.size_t(len(info)),
			u8(cover), C.size_t(len(cover)), C.uint8_t(coverFormat), &cenc, out)
	})
	enc = goBytes(cenc)
	if err != nil {
		return nil, nil, err
	}
	return enc, carrier, nil
}

// HpkeStegoOpenBytes is HpkeStegoOpen with the carrier held in memory.
func HpkeStegoOpenBytes(skR, enc, aad, info, stego []byte, stegoFormat MediaFormat) ([]byte, error) {
	return callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_hpke_stego_open_bytes(
			u8(skR), C.size_t(len(skR)),
			u8(enc), C.size_t(len(enc)),
			u8(aad), C.size_t(len(aad)),
			u8(info), C.size_t(len(info)),
			u8(stego), C.size_t(len(stego)), C.uint8_t(stegoFormat), out)
	})
}
