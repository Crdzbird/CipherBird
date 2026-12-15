package main

import cb "github.com/Crdzbird/CipherBird/bridge/bindings/go/v2/cipherbird"

const cbFlowNote = "Go binding over cgo; every result is a fresh Go slice copied out of the engine's buffer; keys cross as bytes and are parsed on every call; the hybrid KEM is CipherBird's own X25519 and ML-KEM-768 with HKDF-SHA256"

type cipherbirdStack struct {
	ed, p256, kem cb.KeyPair
}

func newCipherbirdStack() FlowStack {
	p256, err := cb.P256GenerateKey()
	must(err, "cipherbird flow p256 keygen")
	return &cipherbirdStack{ed: cb.Ed25519Keygen(), p256: p256, kem: cb.HybridKemKeygen()}
}

func (s *cipherbirdStack) Derive(password, salt []byte) []byte {
	key, err := cb.Argon2idDeriveBytes(password, salt, argonKeyLen, argonTime, argonMemKiB*1024)
	must(err, "cipherbird flow argon2id")
	return key
}

func (s *cipherbirdStack) Seal(key, msg []byte) []byte {
	sealed, err := cb.AES256GCMEncrypt(msg, key, nil)
	must(err, "cipherbird flow seal")
	return sealed
}

func (s *cipherbirdStack) Open(key, sealed []byte) []byte {
	msg, err := cb.AES256GCMDecrypt(sealed, key, nil)
	must(err, "cipherbird flow open")
	return msg
}

func (s *cipherbirdStack) SHA256(msg []byte) [32]byte {
	digest, err := cb.SHA256(msg)
	must(err, "cipherbird flow sha256")
	return [32]byte(digest)
}

func (s *cipherbirdStack) Sign(msg []byte) []byte {
	sig, err := cb.Ed25519Sign(msg, s.ed.Secret)
	must(err, "cipherbird flow sign")
	return sig
}

func (s *cipherbirdStack) Verify(msg, sig []byte) bool {
	return cb.Ed25519Verify(msg, sig, s.ed.Public)
}

func (s *cipherbirdStack) Encaps() (ct, key []byte) {
	r, err := cb.HybridKemEncapsulate(s.kem.Public)
	must(err, "cipherbird flow encapsulate")
	return r.Ciphertext, r.SharedSecret
}

func (s *cipherbirdStack) Decaps(ct []byte) []byte {
	key, err := cb.HybridKemDecapsulate(ct, s.kem.Secret)
	must(err, "cipherbird flow decapsulate")
	return key
}

func (s *cipherbirdStack) SignP256(msg []byte) []byte {
	sig, err := cb.P256Sign(s.p256.Secret, msg)
	must(err, "cipherbird flow p256 sign")
	return sig
}

func (s *cipherbirdStack) VerifyP256(msg, sig []byte) bool {
	return cb.P256Verify(s.p256.Public, msg, sig)
}
