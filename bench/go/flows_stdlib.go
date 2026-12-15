package main

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"

	"golang.org/x/crypto/argon2"
)

const stdFlowNote = "Go standard library, with Argon2id from x/crypto; keys are parsed objects, the AES key is set per message; the hybrid KEM is crypto/ecdh X25519 with a fresh key and crypto/mlkem ML-KEM-768, combined with HKDF-SHA256 (the library's X-Wing is only reachable through HPKE)"

type stdlibStack struct {
	edPub  ed25519.PublicKey
	ed     ed25519.PrivateKey
	p256   *ecdsa.PrivateKey
	x25519 *ecdh.PrivateKey
	dk     *mlkem.DecapsulationKey768
	ek     *mlkem.EncapsulationKey768
}

func newStdlibStack() FlowStack {
	edPub, ed, err := ed25519.GenerateKey(rand.Reader)
	must(err, "stdlib flow ed25519 keygen")
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err, "stdlib flow p256 keygen")
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	must(err, "stdlib flow x25519 keygen")
	dk, err := mlkem.GenerateKey768()
	must(err, "stdlib flow mlkem768 keygen")
	return &stdlibStack{edPub: edPub, ed: ed, p256: p256, x25519: x, dk: dk, ek: dk.EncapsulationKey()}
}

func (s *stdlibStack) Derive(password, salt []byte) []byte {
	return argon2.IDKey(password, salt, argonTime, argonMemKiB, argonThreads, argonKeyLen)
}

func (s *stdlibStack) Seal(key, msg []byte) []byte {
	return newRandomNonceGCM(key).Seal(nil, nil, msg, nil)
}

func (s *stdlibStack) Open(key, sealed []byte) []byte {
	msg, err := newRandomNonceGCM(key).Open(nil, nil, sealed, nil)
	must(err, "stdlib flow open")
	return msg
}

func (s *stdlibStack) SHA256(msg []byte) [32]byte { return sha256.Sum256(msg) }

func (s *stdlibStack) Sign(msg []byte) []byte { return ed25519.Sign(s.ed, msg) }

func (s *stdlibStack) Verify(msg, sig []byte) bool { return ed25519.Verify(s.edPub, msg, sig) }

// combine is HKDF-SHA256 over the two concatenated shared secrets.
func (s *stdlibStack) combine(mlkemSecret, x25519Secret []byte) []byte {
	secrets := append(append(make([]byte, 0, 64), mlkemSecret...), x25519Secret...)
	key, err := hkdf.Key(sha256.New, secrets, nil, "", 32)
	must(err, "stdlib flow hkdf")
	return key
}

// Encaps returns the ML-KEM-768 ciphertext followed by the fresh X25519 key.
func (s *stdlibStack) Encaps() (ct, key []byte) {
	fresh, err := ecdh.X25519().GenerateKey(rand.Reader)
	must(err, "stdlib flow x25519 keygen")
	xSecret, err := fresh.ECDH(s.x25519.PublicKey())
	must(err, "stdlib flow x25519")
	kemSecret, ct := s.ek.Encapsulate()
	return append(ct, fresh.PublicKey().Bytes()...), s.combine(kemSecret, xSecret)
}

func (s *stdlibStack) Decaps(ct []byte) []byte {
	peer, err := ecdh.X25519().NewPublicKey(ct[mlkem.CiphertextSize768:])
	must(err, "stdlib flow x25519 public key")
	xSecret, err := s.x25519.ECDH(peer)
	must(err, "stdlib flow x25519")
	kemSecret, err := s.dk.Decapsulate(ct[:mlkem.CiphertextSize768])
	must(err, "stdlib flow mlkem768 decapsulate")
	return s.combine(kemSecret, xSecret)
}

func (s *stdlibStack) SignP256(msg []byte) []byte {
	digest := sha256.Sum256(msg)
	sig, err := s.p256.Sign(nil, digest[:], crypto.SHA256)
	must(err, "stdlib flow p256 sign")
	return sig
}

func (s *stdlibStack) VerifyP256(msg, sig []byte) bool {
	digest := sha256.Sum256(msg)
	return ecdsa.VerifyASN1(&s.p256.PublicKey, digest[:], sig)
}
