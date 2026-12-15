//go:build !cipherbird_bank

package cipherbird

/*
#include "cipherbird_c.h"
#include <stdlib.h>
*/
import "C"

import (
	"runtime"
	"unsafe"
)

// EntropyFromBytes harvests entropy from media held in memory under the
// default source policy, like EntropyFromFile (or
// EntropyFromFileDeterministic when deterministic is true). The same bytes
// as a file give the same deterministic keys; nothing reaches the disk.
func EntropyFromBytes(media []byte, deterministic bool) (*Entropy, error) {
	det := C.int(0)
	if deterministic {
		det = 1
	}
	var h C.CryptoEntropyHandle
	if err := call(func() C.CryptoStatus {
		return C.cipherbird_entropy_from_bytes(u8(media), C.size_t(len(media)), det, 1.0, 1, &h)
	}); err != nil {
		return nil, err
	}
	e := &Entropy{handle: h}
	runtime.SetFinalizer(e, func(e *Entropy) { e.Close() })
	return e, nil
}

// AssessBytesHealth is AssessFileHealth over media held in memory.
func AssessBytesHealth(media []byte, maxBytes int) (HealthReport, error) {
	var r C.CryptoHealthReport2
	if err := call(func() C.CryptoStatus {
		return C.cipherbird_entropy_assess_health_bytes(u8(media), C.size_t(len(media)), C.size_t(maxBytes), 1.0, &r)
	}); err != nil {
		return HealthReport{}, err
	}
	defer C.cipherbird_health_report2_free(&r)
	return HealthReport{
		MinEntropyPerByte: float64(r.min_entropy_per_byte),
		LongestRun:        uint64(r.longest_run),
		MaxWindowCount:    uint64(r.max_window_count),
		RctPassed:         r.rct_passed != 0,
		AptPassed:         r.apt_passed != 0,
	}, nil
}

// KeyFromBytes derives a 32-byte key from media held in memory.
func KeyFromBytes(media []byte) ([]byte, error) {
	return callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_key_from_bytes(u8(media), C.size_t(len(media)), out)
	})
}

// SealWithBytes is SealFromFile with the key media held in memory.
func SealWithBytes(media []byte, plaintext, aad string) (*Packet, error) {
	cpt := cstrSecret(plaintext)
	caad := C.CString(aad)
	defer wipeFreeStr(cpt)
	defer C.free(unsafe.Pointer(caad))
	var cp C.CryptoPacket
	if err := call(func() C.CryptoStatus {
		return C.cipherbird_seal_with_bytes(u8(media), C.size_t(len(media)), cpt, caad, &cp)
	}); err != nil {
		return nil, err
	}
	pkt := packetFromC(cp)
	return &pkt, nil
}

// OpenWithBytes is OpenFromFile with the key media held in memory.
func OpenWithBytes(media []byte, pkt *Packet, aad string) ([]byte, error) {
	caad := C.CString(aad)
	defer C.free(unsafe.Pointer(caad))
	cp := pkt.toC()
	defer pkt.freeC(&cp)
	return callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_open_with_bytes(u8(media), C.size_t(len(media)), &cp, caad, out)
	})
}
