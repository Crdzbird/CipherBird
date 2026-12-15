//go:build !cipherbird_bank

// The media, entropy, generator and sntrup entry points: present in the full
// profile only. Build with -tags cipherbird_bank to link against a bank-profile
// library, which lacks their symbols.

package cipherbird

/*
#include "cipherbird_c.h"
#include <stdlib.h>
#include <string.h>
*/
import "C"

import (
	"errors"
	"runtime"
	"unsafe"
)

// VaultFromEntropy creates a vault from a MediaEntropy handle.
func VaultFromEntropy(me *Entropy, kdf int) (*Vault, error) {
	var h C.CryptoVaultHandle
	err := call(func() C.CryptoStatus { return C.cipherbird_vault_from_entropy(me.handle, C.int(kdf), &h) })
	runtime.KeepAlive(me)
	if err != nil {
		return nil, err
	}
	v := &Vault{handle: h}
	runtime.SetFinalizer(v, func(v *Vault) { v.Close() })
	return v, nil
}

// SealBoosted encrypts plaintext with an entropy boost (two-factor: master key + media file).
func (v *Vault) SealBoosted(plaintext []byte, aad string, boost *Entropy) (*Packet, error) {
	defer runtime.KeepAlive(v)
	defer runtime.KeepAlive(boost)
	caad := C.CString(aad)
	defer C.free(unsafe.Pointer(caad))
	var cp C.CryptoPacket
	if err := call(func() C.CryptoStatus {
		return C.cipherbird_vault_seal_boosted(v.handle,
			u8(plaintext), C.size_t(len(plaintext)),
			caad, boost.handle, &cp)
	}); err != nil {
		return nil, err
	}
	pkt := packetFromC(cp)
	return &pkt, nil
}

// OpenBoosted decrypts a vault packet with an entropy boost.
func (v *Vault) OpenBoosted(pkt *Packet, aad string, boost *Entropy) ([]byte, error) {
	defer runtime.KeepAlive(v)
	defer runtime.KeepAlive(boost)
	caad := C.CString(aad)
	defer C.free(unsafe.Pointer(caad))
	cp := pkt.toC()
	defer pkt.freeC(&cp)
	return callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_vault_open_boosted(v.handle, &cp, caad, boost.handle, out)
	})
}

// EntropyFromFile harvests entropy from a file (LavaRand mode).
// Different keys every call - best for session keys.
func EntropyFromFile(path string) (*Entropy, error) {
	cp := C.CString(path)
	defer C.free(unsafe.Pointer(cp))
	var h C.CryptoEntropyHandle
	if err := call(func() C.CryptoStatus {
		return C.cipherbird_entropy_from_file(cp, &h)
	}); err != nil {
		return nil, err
	}
	e := &Entropy{handle: h}
	runtime.SetFinalizer(e, func(e *Entropy) { e.Close() })
	return e, nil
}

// EntropyFromFileDeterministic harvests entropy from a file (deterministic).
// Same file always produces same keys - best for cross-process key agreement.
func EntropyFromFileDeterministic(path string) (*Entropy, error) {
	cp := C.CString(path)
	defer C.free(unsafe.Pointer(cp))
	var h C.CryptoEntropyHandle
	if err := call(func() C.CryptoStatus {
		return C.cipherbird_entropy_from_file_deterministic(cp, &h)
	}); err != nil {
		return nil, err
	}
	e := &Entropy{handle: h}
	runtime.SetFinalizer(e, func(e *Entropy) { e.Close() })
	return e, nil
}

// EntropyFromFiles harvests combined entropy from multiple files (LavaRand).
func EntropyFromFiles(paths []string) (*Entropy, error) {
	if len(paths) == 0 {
		return nil, goError(StatusArgument, errors.New("cipherbird: EntropyFromFiles requires at least one path"))
	}
	cPaths := make([]*C.char, len(paths))
	for i, p := range paths {
		cPaths[i] = C.CString(p)
		defer C.free(unsafe.Pointer(cPaths[i]))
	}
	var h C.CryptoEntropyHandle
	if err := call(func() C.CryptoStatus {
		return C.cipherbird_entropy_from_files(&cPaths[0], C.size_t(len(paths)), &h)
	}); err != nil {
		return nil, err
	}
	e := &Entropy{handle: h}
	runtime.SetFinalizer(e, func(e *Entropy) { e.Close() })
	return e, nil
}

// DeriveAll returns all 6 domain-separated keys at once.
func (e *Entropy) DeriveAll() DerivedKeys {
	defer runtime.KeepAlive(e)
	var dk C.CryptoDerivedKeys
	if call(func() C.CryptoStatus { return C.cipherbird_entropy_derive_all(e.handle, &dk) }) != nil {
		return DerivedKeys{}
	}
	return DerivedKeys{
		SymmetricKey:   goBytes(dk.symmetric_key),
		VaultMasterKey: goBytes(dk.vault_master_key),
		SigningSeed:    goBytes(dk.signing_seed),
		BoxSeed:        goBytes(dk.box_seed),
		StreamKey:      goBytes(dk.stream_key),
		RawEntropy:     goBytes(dk.raw_entropy),
	}
}

// SymmetricKey derives a 32-byte symmetric encryption key.
func (e *Entropy) SymmetricKey() ([]byte, error) {
	defer runtime.KeepAlive(e)
	return callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_entropy_symmetric_key(e.handle, out)
	})
}

// Raw returns the 64-byte raw mixed entropy.
func (e *Entropy) Raw() ([]byte, error) {
	defer runtime.KeepAlive(e)
	return callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_entropy_raw(e.handle, out)
	})
}

// Boost returns the 32-byte entropy boost key (for two-factor vault).
func (e *Entropy) Boost() ([]byte, error) {
	defer runtime.KeepAlive(e)
	return callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_entropy_boost(e.handle, out)
	})
}

// Info returns metadata about the entropy source.
func (e *Entropy) Info() EntropyInfo {
	defer runtime.KeepAlive(e)
	var ci C.CryptoEntropyInfo
	if call(func() C.CryptoStatus { return C.cipherbird_entropy_info(e.handle, &ci) }) != nil {
		return EntropyInfo{}
	}
	info := EntropyInfo{
		Path:        C.GoString(ci.path),
		FileSize:    uint64(ci.file_size),
		ChunksRead:  uint64(ci.chunks_read),
		EntropyBits: float64(ci.entropy_bits),
	}
	C.cipherbird_entropy_info_free(&ci)
	return info
}

// Refresh re-mixes fresh system entropy in-place (for long-lived sessions).
func (e *Entropy) Refresh() {
	defer runtime.KeepAlive(e)
	succeeds(func() C.CryptoStatus { return C.cipherbird_entropy_refresh(e.handle) })
}

// Close destroys the entropy handle. Idempotent; cancels the finalizer.
func (e *Entropy) Close() {
	runtime.SetFinalizer(e, nil)
	if e.handle != nil {
		C.cipherbird_entropy_free(e.handle)
		e.handle = nil
	}
}

// -- Convenience functions (no handle needed) ---------------------------------

// KeyFromFile derives a 32-byte key from any file.
func KeyFromFile(path string) ([]byte, error) {
	cp := C.CString(path)
	defer C.free(unsafe.Pointer(cp))
	return callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_key_from_file(cp, out)
	})
}

// SealFromFile encrypts plaintext using a file as the key (one-liner).
func SealFromFile(path, plaintext, aad string) (*Packet, error) {
	cpath := C.CString(path)
	cpt := cstrSecret(plaintext)
	caad := C.CString(aad)
	defer C.free(unsafe.Pointer(cpath))
	defer wipeFreeStr(cpt)
	defer C.free(unsafe.Pointer(caad))
	var cp C.CryptoPacket
	if err := call(func() C.CryptoStatus {
		return C.cipherbird_seal_from_file(cpath, cpt, caad, &cp)
	}); err != nil {
		return nil, err
	}
	pkt := packetFromC(cp)
	return &pkt, nil
}

// OpenFromFile decrypts a packet using a file as the key.
func OpenFromFile(path string, pkt *Packet, aad string) ([]byte, error) {
	cpath := C.CString(path)
	caad := C.CString(aad)
	defer C.free(unsafe.Pointer(cpath))
	defer C.free(unsafe.Pointer(caad))
	cp := pkt.toC()
	defer pkt.freeC(&cp)
	return callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_open_from_file(cpath, &cp, caad, out)
	})
}

// ===============================================================================
// Steganography
// ===============================================================================

// StegoEmbed hides payload bytes inside a cover media file.
func StegoEmbed(coverPath string, payload []byte, outputPath string) error {
	cc := C.CString(coverPath)
	co := C.CString(outputPath)
	defer C.free(unsafe.Pointer(cc))
	defer C.free(unsafe.Pointer(co))
	return call(func() C.CryptoStatus {
		return C.cipherbird_stego_embed(cc,
			u8(payload), C.size_t(len(payload)),
			co)
	})
}

// StegoExtract retrieves hidden bytes from a stego media file.
func StegoExtract(stegoPath string) ([]byte, error) {
	cs := C.CString(stegoPath)
	defer C.free(unsafe.Pointer(cs))
	return callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_stego_extract(cs, out)
	})
}

// StegoCapacity returns the maximum payload size for a cover file.
func StegoCapacity(coverPath string) int {
	cc := C.CString(coverPath)
	defer C.free(unsafe.Pointer(cc))
	var n C.size_t
	if call(func() C.CryptoStatus { return C.cipherbird_stego_capacity(cc, &n) }) != nil {
		return 0
	}
	return int(n)
}

// StegoEmbedKeyed hides payload bytes with key-derived whitening (and, for
// .ppm carriers, block permutation), so no 'CSTG' signature survives. The same
// key must be supplied to StegoExtractKeyed. The payload should still be
// encrypted - the key governs concealment, not confidentiality.
func StegoEmbedKeyed(coverPath string, payload []byte, outputPath string, key []byte) error {
	cc := C.CString(coverPath)
	co := C.CString(outputPath)
	defer C.free(unsafe.Pointer(cc))
	defer C.free(unsafe.Pointer(co))
	return call(func() C.CryptoStatus {
		return C.cipherbird_stego_embed_keyed(cc,
			u8(payload), C.size_t(len(payload)), co,
			u8(key), C.size_t(len(key)))
	})
}

// StegoExtractKeyed retrieves a keyed-embedded payload. A wrong key fails fast.
func StegoExtractKeyed(stegoPath string, key []byte) ([]byte, error) {
	cs := C.CString(stegoPath)
	defer C.free(unsafe.Pointer(cs))
	return callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_stego_extract_keyed(cs, u8(key), C.size_t(len(key)), out)
	})
}

// StegoEmbedEncrypted AEAD-seals plaintext under a key derived from masterKey,
// then hides the ciphertext (always-encrypt: no cleartext in the carrier). The
// carrier must be .ppm. Use StegoExtractDecrypt with the same key to recover.
func StegoEmbedEncrypted(coverPath string, plaintext []byte, outputPath string, masterKey []byte) error {
	cc := C.CString(coverPath)
	co := C.CString(outputPath)
	defer C.free(unsafe.Pointer(cc))
	defer C.free(unsafe.Pointer(co))
	return call(func() C.CryptoStatus {
		return C.cipherbird_stego_embed_encrypted(cc,
			u8(plaintext), C.size_t(len(plaintext)), co,
			u8(masterKey), C.size_t(len(masterKey)))
	})
}

// StegoExtractDecrypt extracts and AEAD-opens a carrier written by
// StegoEmbedEncrypted. Wrong key or tampering returns an error.
func StegoExtractDecrypt(stegoPath string, masterKey []byte) ([]byte, error) {
	cs := C.CString(stegoPath)
	defer C.free(unsafe.Pointer(cs))
	return callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_stego_extract_decrypt(cs, u8(masterKey), C.size_t(len(masterKey)), out)
	})
}

// PhysicalSeal is the two-factor "the photo is the key" seal: keyMediaPath is
// conditioned into AEAD + stego keys, plaintext (binding aad) is sealed and
// hidden in a SEPARATE coverPath, written to outputPath. Both the key-media and
// the stego carrier are required to recover the message.
func PhysicalSeal(keyMediaPath string, plaintext, aad []byte, coverPath, outputPath string) error {
	km := C.CString(keyMediaPath)
	cc := C.CString(coverPath)
	co := C.CString(outputPath)
	defer C.free(unsafe.Pointer(km))
	defer C.free(unsafe.Pointer(cc))
	defer C.free(unsafe.Pointer(co))
	return call(func() C.CryptoStatus {
		return C.cipherbird_physical_seal(km,
			u8(plaintext), C.size_t(len(plaintext)),
			u8(aad), C.size_t(len(aad)),
			cc, co)
	})
}

// PhysicalOpen recovers a PhysicalSeal message: reconstruct keys from
// keyMediaPath, extract from stegoPath, and AEAD-open under aad.
func PhysicalOpen(keyMediaPath string, aad []byte, stegoPath string) ([]byte, error) {
	km := C.CString(keyMediaPath)
	cs := C.CString(stegoPath)
	defer C.free(unsafe.Pointer(km))
	defer C.free(unsafe.Pointer(cs))
	return callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_physical_open(km, u8(aad), C.size_t(len(aad)), cs, out)
	})
}

// FecEncode applies forward error correction to data.
func FecEncode(data []byte, scheme FecScheme) ([]byte, error) {
	return callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_fec_encode(u8(data), C.size_t(len(data)), C.int(scheme), out)
	})
}

// FecDecode recovers originalLen bytes from FEC-encoded data, correcting bit
// errors within the scheme's capability. Returns an error if data is too short.
func FecDecode(data []byte, scheme FecScheme, originalLen int) ([]byte, error) {
	return callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_fec_decode(u8(data), C.size_t(len(data)), C.int(scheme), C.size_t(originalLen), out)
	})
}

// StegoInspect checks whether a file is a structurally valid media carrier and
// whether its content matches its extension.
func StegoInspect(path string) (FileInspection, error) {
	cp := C.CString(path)
	defer C.free(unsafe.Pointer(cp))
	return inspect(func(out *C.CryptoFileInspection) C.CryptoStatus {
		return C.cipherbird_stego_inspect(cp, out)
	})
}

func inspect(f func(out *C.CryptoFileInspection) C.CryptoStatus) (FileInspection, error) {
	var r C.CryptoFileInspection
	if err := call(func() C.CryptoStatus { return f(&r) }); err != nil {
		return FileInspection{}, err
	}
	defer C.cipherbird_file_inspection_free(&r)
	return FileInspection{
		Parses:     r.parses != 0,
		Format:     uint8(r.format),
		ExtMatches: r.ext_matches != 0,
		Width:      uint64(r.width),
		Height:     uint64(r.height),
		FileSize:   uint64(r.file_size),
		Detail:     C.GoString(r.detail),
	}, nil
}

// StegoContentDigest returns the 32-byte BLAKE2b of the whole file. Store it and
// recompute later to detect ANY change (reference-based tamper detection).
func StegoContentDigest(path string) ([]byte, error) {
	cp := C.CString(path)
	defer C.free(unsafe.Pointer(cp))
	return callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_stego_content_digest(cp, out)
	})
}

// StegoDetectHidden runs the heuristic hidden-data probe over a file. See the
// caveats in the returned Note - this is an indicator, not proof.
func StegoDetectHidden(path string) (HiddenDataReport, error) {
	cp := C.CString(path)
	defer C.free(unsafe.Pointer(cp))
	return detectHidden(func(out *C.CryptoHiddenDataReport) C.CryptoStatus {
		return C.cipherbird_stego_detect_hidden(cp, out)
	})
}

func detectHidden(f func(out *C.CryptoHiddenDataReport) C.CryptoStatus) (HiddenDataReport, error) {
	var r C.CryptoHiddenDataReport
	if err := call(func() C.CryptoStatus { return f(&r) }); err != nil {
		return HiddenDataReport{}, err
	}
	defer C.cipherbird_hidden_data_report_free(&r)
	return HiddenDataReport{
		CipherbirdPayload:      r.cipherbird_payload != 0,
		LsbChiSquare:           float64(r.lsb_chi_square),
		LsbEmbeddingLikelihood: float64(r.lsb_embedding_likelihood),
		SamplesAnalysed:        uint64(r.samples_analysed),
		Note:                   C.GoString(r.note),
	}, nil
}

// AssessFileHealth runs the SP 800-90B health tests over a media file. maxBytes
// caps the sample size (0 = default 1 MiB). Use before trusting a file as a
// deterministic key source.
func AssessFileHealth(path string, maxBytes int) (HealthReport, error) {
	cp := C.CString(path)
	defer C.free(unsafe.Pointer(cp))
	var r C.CryptoHealthReport
	if err := call(func() C.CryptoStatus {
		return C.cipherbird_entropy_assess_file_health(cp, C.size_t(maxBytes), &r)
	}); err != nil {
		return HealthReport{}, err
	}
	defer C.cipherbird_health_report_free(&r)
	return HealthReport{
		MinEntropyPerByte: float64(r.min_entropy_per_byte),
		LongestRun:        uint64(r.longest_run),
		MaxWindowCount:    uint64(r.max_window_count),
		RctPassed:         r.rct_passed != 0,
		AptPassed:         r.apt_passed != 0,
	}, nil
}

// ===============================================================================
// ImageFactorSeal (C2) - a shared reference image as an OPRF-gated second factor
// ===============================================================================

// ImageFactorSeal seals plaintext (binding aad) under OPRF(oprfSecretSeed,
// referenceImage), hiding the ciphertext in coverPath to outputPath. Two factors
// are required to open: the OPRF secret AND the exact reference image.
func ImageFactorSeal(oprfSecretSeed []byte, referenceImagePath string, plaintext, aad []byte, coverPath, outputPath string) error {
	ri := C.CString(referenceImagePath)
	cc := C.CString(coverPath)
	co := C.CString(outputPath)
	defer C.free(unsafe.Pointer(ri))
	defer C.free(unsafe.Pointer(cc))
	defer C.free(unsafe.Pointer(co))
	return call(func() C.CryptoStatus {
		return C.cipherbird_image_factor_seal(
			u8(oprfSecretSeed), C.size_t(len(oprfSecretSeed)), ri,
			u8(plaintext), C.size_t(len(plaintext)),
			u8(aad), C.size_t(len(aad)), cc, co)
	})
}

// ImageFactorOpen recovers an ImageFactorSeal message. Wrong secret / wrong
// reference image / tamper to error.
func ImageFactorOpen(oprfSecretSeed []byte, referenceImagePath string, aad []byte, stegoPath string) ([]byte, error) {
	ri := C.CString(referenceImagePath)
	cs := C.CString(stegoPath)
	defer C.free(unsafe.Pointer(ri))
	defer C.free(unsafe.Pointer(cs))
	return callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_image_factor_open(
			u8(oprfSecretSeed), C.size_t(len(oprfSecretSeed)), ri,
			u8(aad), C.size_t(len(aad)), cs, out)
	})
}

// ===============================================================================
// HpkeStegoSeal (C3) - keyed stego bound to an HPKE session
// ===============================================================================

// HpkeStegoSeal seals plaintext to recipient public key pkR, hiding the
// ciphertext in coverPath to outputPath, and returns the PUBLIC KEM encapsulation
// `enc` (transmit it alongside the carrier). Get pkR from HpkeKeygen.
func HpkeStegoSeal(pkR, plaintext, aad, info []byte, coverPath, outputPath string) ([]byte, error) {
	cc := C.CString(coverPath)
	co := C.CString(outputPath)
	defer C.free(unsafe.Pointer(cc))
	defer C.free(unsafe.Pointer(co))
	return callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_hpke_stego_seal(
			u8(pkR), C.size_t(len(pkR)),
			u8(plaintext), C.size_t(len(plaintext)),
			u8(aad), C.size_t(len(aad)),
			u8(info), C.size_t(len(info)), cc, co, out)
	})
}

// HpkeStegoOpen rebuilds the session from enc + recipient secret skR, extracts,
// and AEAD-opens. Only the holder of skR can.
func HpkeStegoOpen(skR, enc, aad, info []byte, stegoPath string) ([]byte, error) {
	cs := C.CString(stegoPath)
	defer C.free(unsafe.Pointer(cs))
	return callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_hpke_stego_open(
			u8(skR), C.size_t(len(skR)),
			u8(enc), C.size_t(len(enc)),
			u8(aad), C.size_t(len(aad)),
			u8(info), C.size_t(len(info)), cs, out)
	})
}

// ===============================================================================
// Post-Quantum - ML-KEM (FIPS 203), ML-DSA (204), SLH-DSA (205)
// ===============================================================================

// SntrupX25519Keygen generates an X25519 + sntrup761 hybrid keypair. sntrup761
// (NTRU Prime) is a different lattice family than ML-KEM - defense-in-diversity.
func SntrupX25519Keygen() KeyPair {
	return keyPair(func(out *C.CryptoKeyPair) C.CryptoStatus {
		return C.cipherbird_sntrup_x25519_keygen(out)
	})
}

// SntrupX25519Encapsulate produces a ciphertext + 32-byte hybrid shared secret.
func SntrupX25519Encapsulate(publicKey []byte) (*KemResult, error) {
	var r C.CryptoKemEncapsResult
	if err := call(func() C.CryptoStatus {
		return C.cipherbird_sntrup_x25519_encapsulate(
			u8(publicKey), C.size_t(len(publicKey)), &r)
	}); err != nil {
		return nil, err
	}
	return &KemResult{Ciphertext: goBytes(r.ciphertext), SharedSecret: goBytes(r.shared_secret)}, nil
}

// SntrupX25519Decapsulate recovers the shared secret from a ciphertext + secret key.
func SntrupX25519Decapsulate(ciphertext, secretKey []byte) ([]byte, error) {
	return callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_sntrup_x25519_decapsulate(
			u8(ciphertext), C.size_t(len(ciphertext)),
			u8(secretKey), C.size_t(len(secretKey)), out)
	})
}

// EntropyFromFilesDeterministic harvests entropy from multiple files in
// deterministic mode (no system-entropy mixing), yielding reproducible keys for
// the same inputs.
func EntropyFromFilesDeterministic(paths []string) (*Entropy, error) {
	if len(paths) == 0 {
		return nil, goError(StatusArgument, errors.New("cipherbird: EntropyFromFilesDeterministic requires at least one path"))
	}
	cPaths := make([]*C.char, len(paths))
	for i, p := range paths {
		cPaths[i] = C.CString(p)
		defer C.free(unsafe.Pointer(cPaths[i]))
	}
	var h C.CryptoEntropyHandle
	if err := call(func() C.CryptoStatus {
		return C.cipherbird_entropy_from_files_deterministic(&cPaths[0], C.size_t(len(paths)), &h)
	}); err != nil {
		return nil, err
	}
	e := &Entropy{handle: h}
	runtime.SetFinalizer(e, func(e *Entropy) { e.Close() })
	return e, nil
}

// AsymBundle derives a full asymmetric key bundle (X25519 + Ed25519) from this
// entropy source.
func (e *Entropy) AsymBundle() (AsymBundle, error) {
	defer runtime.KeepAlive(e)
	var cb C.CryptoAsymBundle
	if err := call(func() C.CryptoStatus {
		return C.cipherbird_entropy_asym_bundle(e.handle, &cb)
	}); err != nil {
		return AsymBundle{}, err
	}
	return AsymBundle{
		BoxPublic:  goBytes(cb.box_public),
		BoxSecret:  goBytes(cb.box_secret),
		SignPublic: goBytes(cb.sign_public),
		SignSecret: goBytes(cb.sign_secret),
	}, nil
}

// ===============================================================================
// MolecularVault - maximum-assurance layered encryption
//
// Cascade of XChaCha20-Poly1305 o AES-256-GCM-SIV under a key-committing outer
// layer, keyed by Argon2id(passphrase) or a caller-supplied 32-byte master.
// Composition of vetted primitives only - no new cryptography. Requires the
// native library to be built with OpenSSL (for the GCM-SIV layer).
// ===============================================================================

func init() {
	keyFromFileDeterministicFn = func(path string) ([]byte, error) {
		e, err := EntropyFromFileDeterministic(path)
		if err != nil {
			return nil, err
		}
		defer e.Close()
		return e.SymmetricKey()
	}
	stegoEmbedFn = StegoEmbed
	stegoExtractFn = StegoExtract
	fecEncodeFn = FecEncode
	fecDecodeFn = FecDecode
}
