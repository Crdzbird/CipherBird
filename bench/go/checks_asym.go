package main

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"math/big"

	cb "github.com/Crdzbird/CipherBird/bridge/bindings/go/v2/cipherbird"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	secpecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/curve25519"
)

func checkEd25519() {
	msg := randBytes(64)
	kp := cb.Ed25519Keygen()
	sig, err := cb.Ed25519Sign(msg, kp.Secret)
	must(err, "cipherbird ed25519 sign")
	mustTrue(cb.Ed25519Verify(msg, sig, kp.Public), "cipherbird ed25519 verify")
	mustTrue(!cb.Ed25519Verify(randBytes(64), sig, kp.Public), "cipherbird ed25519 rejects another message")
	mustTrue(ed25519.Verify(kp.Public, msg, sig), "stdlib verifies cipherbird's ed25519 signature")
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	must(err, "stdlib ed25519 keygen")
	mustTrue(ed25519.Verify(pub, msg, ed25519.Sign(priv, msg)), "stdlib ed25519 round trip")
}

func checkX25519() {
	a, b := cb.X25519Keygen(), cb.X25519Keygen()
	ab, err := cb.X25519SharedSecret(a.Secret, b.Public)
	must(err, "cipherbird x25519")
	ba, err := cb.X25519SharedSecret(b.Secret, a.Public)
	must(err, "cipherbird x25519")
	same("cipherbird x25519 both sides", ab, ba)
	sa, err := ecdh.X25519().NewPrivateKey(a.Secret)
	must(err, "stdlib x25519 key")
	pb, err := ecdh.X25519().NewPublicKey(b.Public)
	must(err, "stdlib x25519 public key")
	s, err := sa.ECDH(pb)
	must(err, "stdlib x25519")
	same("x25519 cipherbird vs stdlib", ab, s)
	x, err := curve25519.X25519(a.Secret, b.Public)
	must(err, "x/crypto x25519")
	same("x25519 cipherbird vs x/crypto", ab, x)
}

func checkP256() {
	msg := randBytes(64)
	kp, err := cb.P256GenerateKey()
	must(err, "cipherbird p256 keygen")
	sig, err := cb.P256Sign(kp.Secret, msg)
	must(err, "cipherbird p256 sign")
	mustTrue(cb.P256Verify(kp.Public, msg, sig), "cipherbird p256 verify")
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), kp.Public)
	must(err, "stdlib parses cipherbird's p256 key")
	h := sha256.Sum256(msg)
	r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
	mustTrue(ecdsa.Verify(pub, h[:], r, s), "stdlib verifies cipherbird's p256 signature")
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err, "stdlib p256 keygen")
	der, err := priv.Sign(nil, h[:], crypto.SHA256)
	must(err, "stdlib p256 sign")
	mustTrue(ecdsa.VerifyASN1(&priv.PublicKey, h[:], der), "stdlib p256 round trip")
}

func checkSecp256k1() {
	digest := randBytes(32)
	kp := cb.Secp256k1Keygen()
	sig, err := cb.Secp256k1Sign(digest, kp.Secret)
	must(err, "cipherbird secp256k1 sign")
	mustTrue(cb.Secp256k1Verify(digest, sig[:64], kp.Public), "cipherbird secp256k1 verify")
	key := secp256k1.PrivKeyFromBytes(kp.Secret)
	compact := secpecdsa.SignCompact(key, digest, false)
	same("secp256k1 RFC 6979 r||s cipherbird vs decred", sig[:64], compact[1:])
	pub, _, err := secpecdsa.RecoverCompact(compact, digest)
	must(err, "decred secp256k1 recover")
	same("decred secp256k1 recovers the key", pub.SerializeUncompressed(), kp.Public)
}
