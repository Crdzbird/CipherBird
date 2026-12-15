package main

import cb "github.com/Crdzbird/CipherBird/bridge/bindings/go/v2/cipherbird"

const (
	cbMlkem768 = 1
	cbMldsa65  = 1
)

const cbKeyNote = cbNote + "; keys cross as bytes and are parsed on every call"

func cipherbirdEd25519() []Bench {
	kp := cb.Ed25519Keygen()
	msg := randBytes(64)
	sig, err := cb.Ed25519Sign(msg, kp.Secret)
	must(err, "ed25519 sign")
	return []Bench{
		loop(libCipherbird, "ed25519-keygen", 0, cbNote, func() { consume(cb.Ed25519Keygen().Public) }),
		loop(libCipherbird, "ed25519-sign", 64, cbKeyNote, func() {
			s, err := cb.Ed25519Sign(msg, kp.Secret)
			must(err, "ed25519-sign")
			consume(s)
		}),
		loop(libCipherbird, "ed25519-verify", 64, cbKeyNote, func() {
			mustTrue(cb.Ed25519Verify(msg, sig, kp.Public), "ed25519-verify")
		}),
	}
}

func cipherbirdEcc() []Bench {
	a, b := cb.X25519Keygen(), cb.X25519Keygen()
	p, err := cb.P256GenerateKey()
	must(err, "p256 keygen")
	msg := randBytes(64)
	psig, err := cb.P256Sign(p.Secret, msg)
	must(err, "p256 sign")
	k := cb.Secp256k1Keygen()
	digest := randBytes(32)
	p256Note := cbKeyNote + "; SHA-256 inside the call, RFC 6979 nonces, raw r||s"
	return []Bench{
		loop(libCipherbird, "x25519", 0, cbKeyNote, func() {
			s, err := cb.X25519SharedSecret(a.Secret, b.Public)
			must(err, "x25519")
			consume(s)
		}),
		loop(libCipherbird, "p256-sign", 64, p256Note, func() {
			s, err := cb.P256Sign(p.Secret, msg)
			must(err, "p256-sign")
			consume(s)
		}),
		loop(libCipherbird, "p256-verify", 64, p256Note, func() {
			mustTrue(cb.P256Verify(p.Public, msg, psig), "p256-verify")
		}),
		loop(libCipherbird, "secp256k1-sign", 32, cbKeyNote+"; recoverable 65-byte signature, RFC 6979 nonces", func() {
			s, err := cb.Secp256k1Sign(digest, k.Secret)
			must(err, "secp256k1-sign")
			consume(s)
		}),
	}
}

func cipherbirdBls() []Bench {
	kp := cb.BlsKeygen()
	msg := randBytes(64)
	sig, err := cb.BlsSign(msg, kp.Secret)
	must(err, "bls sign")
	return []Bench{
		loop(libCipherbird, "bls12381-sign", 64, cbKeyNote+"; blst, minimal-pubkey (G1 keys, G2 signatures)", func() {
			s, err := cb.BlsSign(msg, kp.Secret)
			must(err, "bls12381-sign")
			consume(s)
		}),
		loop(libCipherbird, "bls12381-verify", 64, cbKeyNote+"; blst, minimal-pubkey (G1 keys, G2 signatures)", func() {
			mustTrue(cb.BlsVerify(msg, sig, kp.Public), "bls12381-verify")
		}),
	}
}

// CipherbirdAsymmetric lists the signature, key-exchange and KEM operations of the binding.
func CipherbirdAsymmetric() []Bench {
	out := append(cipherbirdEd25519(), cipherbirdEcc()...)
	out = append(out, cipherbirdPQ()...)
	return append(out, cipherbirdBls()...)
}
