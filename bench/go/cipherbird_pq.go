package main

import cb "github.com/Crdzbird/CipherBird/bridge/bindings/go/v2/cipherbird"

func cipherbirdPQ() []Bench {
	kem := cb.MlKemKeygen(cbMlkem768)
	enc, err := cb.MlKemEncapsulate(kem.Public, cbMlkem768)
	must(err, "ml-kem encapsulate")
	dsa := cb.MlDsaKeygen(cbMldsa65)
	msg := randBytes(64)
	sig, err := cb.MlDsaSign(msg, dsa.Secret, cbMldsa65)
	must(err, "ml-dsa sign")
	hyb := cb.HybridKemKeygen()
	return []Bench{
		loop(libCipherbird, "mlkem768-keygen", 0, cbNote, func() { consume(cb.MlKemKeygen(cbMlkem768).Public) }),
		loop(libCipherbird, "mlkem768-encaps", 0, cbKeyNote, func() {
			r, err := cb.MlKemEncapsulate(kem.Public, cbMlkem768)
			must(err, "mlkem768-encaps")
			consume(r.SharedSecret)
		}),
		loop(libCipherbird, "mlkem768-decaps", 0, cbKeyNote, func() {
			ss, err := cb.MlKemDecapsulate(enc.Ciphertext, kem.Secret, cbMlkem768)
			must(err, "mlkem768-decaps")
			consume(ss)
		}),
		loop(libCipherbird, "mldsa65-keygen", 0, cbNote, func() { consume(cb.MlDsaKeygen(cbMldsa65).Public) }),
		loop(libCipherbird, "mldsa65-sign", 64, cbKeyNote, func() {
			s, err := cb.MlDsaSign(msg, dsa.Secret, cbMldsa65)
			must(err, "mldsa65-sign")
			consume(s)
		}),
		loop(libCipherbird, "mldsa65-verify", 64, cbKeyNote, func() {
			mustTrue(cb.MlDsaVerify(msg, sig, dsa.Public, cbMldsa65), "mldsa65-verify")
		}),
		loop(libCipherbird, "hybrid-kem-x25519-mlkem768", 0, cbKeyNote+"; CipherBird's own HKDF-SHA256 combiner, not X-Wing", func() {
			r, err := cb.HybridKemEncapsulate(hyb.Public)
			must(err, "hybrid encapsulate")
			ss, err := cb.HybridKemDecapsulate(r.Ciphertext, hyb.Secret)
			must(err, "hybrid decapsulate")
			consume(ss)
		}),
	}
}
