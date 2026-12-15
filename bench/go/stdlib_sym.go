package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
)

const stdShaNote = "ARMv8 SHA-2 instructions (assembly)"

const stdGcmNote = "hardware AES and PMULL (assembly); cipher.NewGCMWithRandomNonce draws the nonce and prepends it, the same work as CipherBird's call"

func stdHmac() Bench {
	key, msg := randBytes(32), randBytes(1024)
	return loop(libStdlib, "hmac-sha256", 1024, stdShaNote+"; hmac.New per message, as a one-shot call", func() {
		m := hmac.New(sha256.New, key)
		m.Write(msg)
		consume(m.Sum(nil))
	})
}

func newRandomNonceGCM(key []byte) cipher.AEAD {
	block, err := aes.NewCipher(key)
	must(err, "aes.NewCipher")
	aead, err := cipher.NewGCMWithRandomNonce(block)
	must(err, "cipher.NewGCMWithRandomNonce")
	return aead
}

func stdAes() []Bench {
	aead := newRandomNonceGCM(randBytes(32))
	var out []Bench
	for _, size := range aeadSizes {
		pt := randBytes(size)
		out = append(out, loop(libStdlib, "aes256gcm", size, stdGcmNote, func() {
			consume(aead.Seal(nil, nil, pt, nil))
		}))
	}
	ct := aead.Seal(nil, nil, randBytes(mib), nil)
	out = append(out, loop(libStdlib, "aes256gcm-open", mib, stdGcmNote, func() {
		pt, err := aead.Open(nil, nil, ct, nil)
		must(err, "aes256gcm-open")
		consume(pt)
	}))
	return out
}

// StdlibSymmetric lists the hash, MAC and AEAD operations of the Go standard library.
func StdlibSymmetric() []Bench {
	var out []Bench
	out = append(out, digestBenches(libStdlib, stdShaNote, "sha256", sha256Sizes, func(m []byte) byte { d := sha256.Sum256(m); return d[0] })...)
	out = append(out, digestBenches(libStdlib, stdShaNote, "sha512", hashSizes, func(m []byte) byte { d := sha512.Sum512(m); return d[0] })...)
	out = append(out, stdHmac())
	return append(out, stdAes()...)
}
