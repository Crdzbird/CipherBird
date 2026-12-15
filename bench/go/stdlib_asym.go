package main

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
)

const stdKeyNote = "keys are parsed objects built outside the loop"

func stdEd25519() []Bench {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	must(err, "ed25519.GenerateKey")
	msg := randBytes(64)
	sig := ed25519.Sign(priv, msg)
	return []Bench{
		loop(libStdlib, "ed25519-keygen", 0, "pure Go", func() {
			p, _, err := ed25519.GenerateKey(rand.Reader)
			must(err, "ed25519-keygen")
			consume(p)
		}),
		loop(libStdlib, "ed25519-sign", 64, "pure Go; "+stdKeyNote, func() { consume(ed25519.Sign(priv, msg)) }),
		loop(libStdlib, "ed25519-verify", 64, "pure Go; "+stdKeyNote, func() {
			mustTrue(ed25519.Verify(pub, msg, sig), "ed25519-verify")
		}),
	}
}

func stdX25519() Bench {
	a, err := ecdh.X25519().GenerateKey(rand.Reader)
	must(err, "x25519 keygen")
	b, err := ecdh.X25519().GenerateKey(rand.Reader)
	must(err, "x25519 keygen")
	peer := b.PublicKey()
	return loop(libStdlib, "x25519", 0, "crypto/ecdh, pure Go; "+stdKeyNote, func() {
		s, err := a.ECDH(peer)
		must(err, "x25519")
		consume(s)
	})
}

func stdP256() []Bench {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err, "ecdsa.GenerateKey")
	msg := randBytes(64)
	h := sha256.Sum256(msg)
	sig, err := priv.Sign(nil, h[:], crypto.SHA256)
	must(err, "p256 sign")
	note := "field arithmetic in arm64 assembly; " + stdKeyNote + "; SHA-256 inside the loop, RFC 6979 nonces (Sign with a nil reader), ASN.1 DER signature"
	return []Bench{
		loop(libStdlib, "p256-sign", 64, note, func() {
			d := sha256.Sum256(msg)
			s, err := priv.Sign(nil, d[:], crypto.SHA256)
			must(err, "p256-sign")
			consume(s)
		}),
		loop(libStdlib, "p256-verify", 64, note, func() {
			d := sha256.Sum256(msg)
			mustTrue(ecdsa.VerifyASN1(&priv.PublicKey, d[:], sig), "p256-verify")
		}),
	}
}

// StdlibAsymmetric lists the signature, key-exchange and post-quantum operations of the Go standard library.
func StdlibAsymmetric() []Bench {
	out := append(stdEd25519(), stdX25519())
	out = append(out, stdP256()...)
	return append(out, stdPQ()...)
}
