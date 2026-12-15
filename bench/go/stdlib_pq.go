package main

import (
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
)

const stdPQNote = "pure Go; " + stdKeyNote

func stdMlkem() []Bench {
	dk, err := mlkem.GenerateKey768()
	must(err, "mlkem.GenerateKey768")
	ek := dk.EncapsulationKey()
	_, ct := ek.Encapsulate()
	return []Bench{
		loop(libStdlib, "mlkem768-keygen", 0, "pure Go; the encoded public key is produced, as CipherBird returns it", func() {
			k, err := mlkem.GenerateKey768()
			must(err, "mlkem768-keygen")
			consume(k.EncapsulationKey().Bytes())
		}),
		loop(libStdlib, "mlkem768-encaps", 0, stdPQNote, func() {
			ss, _ := ek.Encapsulate()
			consume(ss)
		}),
		loop(libStdlib, "mlkem768-decaps", 0, stdPQNote, func() {
			ss, err := dk.Decapsulate(ct)
			must(err, "mlkem768-decaps")
			consume(ss)
		}),
	}
}

func stdMldsa() []Bench {
	params := mldsa.MLDSA65()
	sk, err := mldsa.GenerateKey(params)
	must(err, "mldsa.GenerateKey")
	pk := sk.PublicKey()
	msg := randBytes(64)
	sig, err := sk.Sign(rand.Reader, msg, nil)
	must(err, "mldsa sign")
	return []Bench{
		loop(libStdlib, "mldsa65-keygen", 0, "pure Go; the encoded public key is produced, as CipherBird returns it", func() {
			k, err := mldsa.GenerateKey(params)
			must(err, "mldsa65-keygen")
			consume(k.PublicKey().Bytes())
		}),
		loop(libStdlib, "mldsa65-sign", 64, stdPQNote+"; hedged (randomized) signing", func() {
			s, err := sk.Sign(rand.Reader, msg, nil)
			must(err, "mldsa65-sign")
			consume(s)
		}),
		loop(libStdlib, "mldsa65-verify", 64, stdPQNote, func() {
			must(mldsa.Verify(pk, msg, sig, nil), "mldsa65-verify")
		}),
	}
}

func stdPQ() []Bench {
	return append(stdMlkem(), stdMldsa()...)
}
