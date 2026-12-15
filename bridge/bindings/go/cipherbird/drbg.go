package cipherbird

// HMAC-DRBG and Fortuna, present in every profile that has libsodium, the
// bank profile included.

/*
#include "cipherbird_c.h"
*/
import "C"

import "runtime"

// NewDrbg instantiates an HMAC-DRBG from entropy (>= 32 bytes), an optional
// nonce, and an optional personalization string.
func NewDrbg(entropy, nonce, personalization []byte) (*Drbg, error) {
	var h C.CryptoDrbgHandle
	if err := call(func() C.CryptoStatus {
		return C.cipherbird_drbg_instantiate(
			u8(entropy), C.size_t(len(entropy)),
			u8(nonce), C.size_t(len(nonce)),
			u8(personalization), C.size_t(len(personalization)), &h)
	}); err != nil {
		return nil, err
	}
	d := &Drbg{handle: h}
	runtime.SetFinalizer(d, func(d *Drbg) { d.Close() })
	return d, nil
}

// Generate returns numBytes pseudo-random bytes (<= 65536), optional additional input.
func (d *Drbg) Generate(numBytes int, additional []byte) ([]byte, error) {
	r, err := callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_drbg_generate(
			d.handle, C.size_t(numBytes), u8(additional), C.size_t(len(additional)), out)
	})
	runtime.KeepAlive(d)
	return r, err
}

// Reseed folds fresh entropy into the state.
func (d *Drbg) Reseed(entropy, additional []byte) error {
	err := call(func() C.CryptoStatus {
		return C.cipherbird_drbg_reseed(
			d.handle, u8(entropy), C.size_t(len(entropy)), u8(additional), C.size_t(len(additional)))
	})
	runtime.KeepAlive(d)
	return err
}

// Close frees the native handle (idempotent).
func (d *Drbg) Close() {
	runtime.SetFinalizer(d, nil)
	if d.handle != nil {
		C.cipherbird_drbg_free(d.handle)
		d.handle = nil
	}
}

// NewFortuna creates a new, unseeded pool.
func NewFortuna() *Fortuna {
	var h C.CryptoFortunaHandle
	succeeds(func() C.CryptoStatus { return C.cipherbird_fortuna_new(&h) })
	f := &Fortuna{handle: h}
	runtime.SetFinalizer(f, func(f *Fortuna) { f.Close() })
	return f
}

// AddEntropy adds an entropy event from logical source sourceID.
func (f *Fortuna) AddEntropy(sourceID byte, data []byte) {
	succeeds(func() C.CryptoStatus {
		return C.cipherbird_fortuna_add_entropy(f.handle, C.uint8_t(sourceID), u8(data), C.size_t(len(data)))
	})
	runtime.KeepAlive(f)
}

// Generate returns numBytes; errors if the pool has never been seeded.
func (f *Fortuna) Generate(numBytes int) ([]byte, error) {
	r, err := callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_fortuna_generate(f.handle, C.size_t(numBytes), out)
	})
	runtime.KeepAlive(f)
	return r, err
}

// Reseed forces a reseed now (folds in the catch-up-scheduled pools).
func (f *Fortuna) Reseed() {
	succeeds(func() C.CryptoStatus { return C.cipherbird_fortuna_reseed(f.handle) })
	runtime.KeepAlive(f)
}

// ReseedCount returns the number of reseeds so far (0 = never seeded).
func (f *Fortuna) ReseedCount() uint64 {
	n := uint64(C.cipherbird_fortuna_reseed_count(f.handle))
	runtime.KeepAlive(f)
	return n
}

// Close frees the native handle (idempotent).
func (f *Fortuna) Close() {
	runtime.SetFinalizer(f, nil)
	if f.handle != nil {
		C.cipherbird_fortuna_free(f.handle)
		f.handle = nil
	}
}
