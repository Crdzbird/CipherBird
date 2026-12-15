package main

import (
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"

	cb "github.com/Crdzbird/CipherBird/bridge/bindings/go/v2/cipherbird"
	"github.com/cloudflare/circl/kem/hybrid"
	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"github.com/cloudflare/circl/sign/bls"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func checkMlkem() {
	kp := cb.MlKemKeygen(cbMlkem768)
	enc, err := cb.MlKemEncapsulate(kp.Public, cbMlkem768)
	must(err, "cipherbird mlkem768 encapsulate")
	ss, err := cb.MlKemDecapsulate(enc.Ciphertext, kp.Secret, cbMlkem768)
	must(err, "cipherbird mlkem768 decapsulate")
	same("cipherbird mlkem768 both sides", ss, enc.SharedSecret)
	dk, err := mlkem.GenerateKey768()
	must(err, "stdlib mlkem768 keygen")
	theirs, err := cb.MlKemEncapsulate(dk.EncapsulationKey().Bytes(), cbMlkem768)
	must(err, "cipherbird encapsulates to a stdlib key")
	ss, err = dk.Decapsulate(theirs.Ciphertext)
	must(err, "stdlib mlkem768 decapsulate")
	same("mlkem768 cipherbird to stdlib", ss, theirs.SharedSecret)
	s := mlkem768.Scheme()
	pk, err := s.UnmarshalBinaryPublicKey(kp.Public)
	must(err, "circl parses cipherbird's mlkem768 key")
	ct, css, err := s.Encapsulate(pk)
	must(err, "circl mlkem768 encapsulate")
	ss, err = cb.MlKemDecapsulate(ct, kp.Secret, cbMlkem768)
	must(err, "cipherbird decapsulates circl's ciphertext")
	same("mlkem768 circl to cipherbird", ss, css)
}

func checkMldsa() {
	msg := randBytes(64)
	kp := cb.MlDsaKeygen(cbMldsa65)
	sig, err := cb.MlDsaSign(msg, kp.Secret, cbMldsa65)
	must(err, "cipherbird mldsa65 sign")
	mustTrue(cb.MlDsaVerify(msg, sig, kp.Public, cbMldsa65), "cipherbird mldsa65 verify")
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), kp.Public)
	must(err, "stdlib parses cipherbird's mldsa65 key")
	must(mldsa.Verify(pk, msg, sig, nil), "stdlib verifies cipherbird's mldsa65 signature")
	var cpk mldsa65.PublicKey
	must(cpk.UnmarshalBinary(kp.Public), "circl parses cipherbird's mldsa65 key")
	mustTrue(mldsa65.Verify(&cpk, msg, nil, sig), "circl verifies cipherbird's mldsa65 signature")
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	must(err, "stdlib mldsa65 keygen")
	ssig, err := sk.Sign(rand.Reader, msg, nil)
	must(err, "stdlib mldsa65 sign")
	mustTrue(cb.MlDsaVerify(msg, ssig, sk.PublicKey().Bytes(), cbMldsa65), "cipherbird verifies stdlib's mldsa65 signature")
}

func checkHybridAndBls() {
	hk := cb.HybridKemKeygen()
	enc, err := cb.HybridKemEncapsulate(hk.Public)
	must(err, "cipherbird hybrid encapsulate")
	ss, err := cb.HybridKemDecapsulate(enc.Ciphertext, hk.Secret)
	must(err, "cipherbird hybrid decapsulate")
	same("cipherbird hybrid kem both sides", ss, enc.SharedSecret)
	hs := hybrid.X25519MLKEM768()
	pk, sk, err := hs.GenerateKeyPair()
	must(err, "circl hybrid keygen")
	ct, css, err := hs.Encapsulate(pk)
	must(err, "circl hybrid encapsulate")
	ss, err = hs.Decapsulate(sk, ct)
	must(err, "circl hybrid decapsulate")
	same("circl X25519MLKEM768 both sides", ss, css)
	msg := randBytes(64)
	bk := cb.BlsKeygen()
	sig, err := cb.BlsSign(msg, bk.Secret)
	must(err, "cipherbird bls sign")
	mustTrue(cb.BlsVerify(msg, sig, bk.Public), "cipherbird bls verify")
	var bpk bls.PublicKey[bls.KeyG1SigG2]
	must(bpk.UnmarshalBinary(bk.Public), "circl parses cipherbird's bls key")
	mustTrue(bls.Verify(&bpk, msg, sig), "circl verifies cipherbird's bls signature")
	csk, err := bls.KeyGen[bls.KeyG1SigG2](randBytes(32), nil, nil)
	must(err, "circl bls keygen")
	mustTrue(bls.Verify(csk.PublicKey(), msg, bls.Sign(csk, msg)), "circl bls round trip")
}

// CheckAll stops the run unless every library computes correctly here.
func CheckAll() {
	checkHashes()
	checkAeads()
	checkEd25519()
	checkX25519()
	checkP256()
	checkSecp256k1()
	checkMlkem()
	checkMldsa()
	checkHybridAndBls()
	checkFlows()
}
