package main

import (
	"crypto/cipher"
	"crypto/rand"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

const xAeadNote = "ChaCha20 in arm64 NEON assembly, Poly1305 in pure Go; a random nonce is drawn per call and prepended, as CipherBird's binding does"

// sealRandomNonce is the documented x/crypto pattern: draw a random nonce
// and return nonce||ciphertext||tag in one allocation.
func sealRandomNonce(aead cipher.AEAD, pt []byte) []byte {
	ns := aead.NonceSize()
	buf := make([]byte, ns, ns+len(pt)+aead.Overhead())
	_, err := rand.Read(buf)
	must(err, "crypto/rand")
	return aead.Seal(buf, buf, pt, nil)
}

func xAead(op string, newAEAD func([]byte) (cipher.AEAD, error)) []Bench {
	aead, err := newAEAD(randBytes(32))
	must(err, op)
	var out []Bench
	for _, size := range aeadSizes {
		pt := randBytes(size)
		out = append(out, loop(libXCrypto, op, size, xAeadNote, func() { consume(sealRandomNonce(aead, pt)) }))
	}
	return out
}

func xX25519() Bench {
	a, b := randBytes(32), randBytes(32)
	pb, err := curve25519.X25519(b, curve25519.Basepoint)
	must(err, "x25519 public key")
	return loop(libXCrypto, "x25519", 0, "curve25519.X25519 on raw bytes, a wrapper over crypto/ecdh; pure Go", func() {
		s, err := curve25519.X25519(a, pb)
		must(err, "x25519")
		consume(s)
	})
}

func xArgon2() Bench {
	salt := randBytes(16)
	pw := []byte(argonPassword)
	return loop(libXCrypto, "argon2id", argonKeyLen, "pure Go on arm64", func() {
		consume(argon2.IDKey(pw, salt, argonTime, argonMemKiB, argonThreads, argonKeyLen))
	})
}

// XCrypto lists the operations of golang.org/x/crypto.
func XCrypto() []Bench {
	out := digestBenches(libXCrypto, "pure Go on arm64", "blake2b-256", hashSizes, func(m []byte) byte {
		d := blake2b.Sum256(m)
		return d[0]
	})
	out = append(out, xAead("chacha20poly1305-ietf", chacha20poly1305.New)...)
	out = append(out, xAead("xchacha20poly1305", chacha20poly1305.NewX)...)
	return append(out, xX25519(), xArgon2())
}
