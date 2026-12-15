package main

import (
	"crypto/rand"

	"github.com/cloudflare/circl/kem/hybrid"
	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"github.com/cloudflare/circl/sign/bls"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const circlNote = "mostly pure Go with a few small arm64 assembly kernels; keys are parsed objects built outside the loop"

func circlMlkem() []Bench {
	s := mlkem768.Scheme()
	pk, sk, err := s.GenerateKeyPair()
	must(err, "circl mlkem768 keygen")
	ct, _, err := s.Encapsulate(pk)
	must(err, "circl mlkem768 encapsulate")
	return []Bench{
		loop(libCircl, "mlkem768-keygen", 0, circlNote+"; the encoded public key is produced", func() {
			p, _, err := s.GenerateKeyPair()
			must(err, "mlkem768-keygen")
			b, err := p.MarshalBinary()
			must(err, "mlkem768 public key encoding")
			consume(b)
		}),
		loop(libCircl, "mlkem768-encaps", 0, circlNote, func() {
			_, ss, err := s.Encapsulate(pk)
			must(err, "mlkem768-encaps")
			consume(ss)
		}),
		loop(libCircl, "mlkem768-decaps", 0, circlNote, func() {
			ss, err := s.Decapsulate(sk, ct)
			must(err, "mlkem768-decaps")
			consume(ss)
		}),
	}
}

func circlMldsa() []Bench {
	pk, sk, err := mldsa65.GenerateKey(rand.Reader)
	must(err, "circl mldsa65 keygen")
	msg := randBytes(64)
	sig := make([]byte, mldsa65.SignatureSize)
	must(mldsa65.SignTo(sk, msg, nil, true, sig), "circl mldsa65 sign")
	return []Bench{
		loop(libCircl, "mldsa65-keygen", 0, circlNote+"; the encoded public key is produced", func() {
			p, _, err := mldsa65.GenerateKey(rand.Reader)
			must(err, "mldsa65-keygen")
			consume(p.Bytes())
		}),
		loop(libCircl, "mldsa65-sign", 64, circlNote+"; hedged (randomized) signing", func() {
			s := make([]byte, mldsa65.SignatureSize)
			must(mldsa65.SignTo(sk, msg, nil, true, s), "mldsa65-sign")
			consume(s)
		}),
		loop(libCircl, "mldsa65-verify", 64, circlNote, func() {
			mustTrue(mldsa65.Verify(pk, msg, nil, sig), "mldsa65-verify")
		}),
	}
}

func circlHybrid() Bench {
	s := hybrid.X25519MLKEM768()
	pk, sk, err := s.GenerateKeyPair()
	must(err, "circl X25519MLKEM768 keygen")
	return loop(libCircl, "hybrid-kem-x25519-mlkem768", 0, circlNote+"; X25519MLKEM768 as TLS uses it (secrets concatenated, no KDF)", func() {
		ct, _, err := s.Encapsulate(pk)
		must(err, "hybrid encapsulate")
		ss, err := s.Decapsulate(sk, ct)
		must(err, "hybrid decapsulate")
		consume(ss)
	})
}

func circlBls() []Bench {
	sk, err := bls.KeyGen[bls.KeyG1SigG2](randBytes(32), nil, nil)
	must(err, "circl bls keygen")
	pk := sk.PublicKey()
	msg := randBytes(64)
	sig := bls.Sign(sk, msg)
	note := "pure Go; G1 keys, G2 signatures, basic scheme; keys are parsed objects built outside the loop"
	return []Bench{
		loop(libCircl, "bls12381-sign", 64, note, func() { consume(bls.Sign(sk, msg)) }),
		loop(libCircl, "bls12381-verify", 64, note, func() {
			mustTrue(bls.Verify(pk, msg, sig), "bls12381-verify")
		}),
	}
}

// Circl lists the operations of Cloudflare CIRCL.
func Circl() []Bench {
	out := append(circlMlkem(), circlMldsa()...)
	out = append(out, circlHybrid())
	return append(out, circlBls()...)
}
