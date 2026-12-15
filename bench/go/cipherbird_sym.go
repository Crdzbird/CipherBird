package main

import cb "github.com/Crdzbird/CipherBird/bridge/bindings/go/v2/cipherbird"

const cbNote = "Go binding over cgo; every call returns a freshly allocated Go slice copied out of the engine's buffer"

const cbAeadNote = cbNote + "; the engine draws a random nonce per call (libsodium randombytes_buf, about 1.5 us per call on the measuring machine, which dominates small messages) and returns nonce||ciphertext||tag"

const cbPortable = cbNote + "; libsodium's portable C on arm64"

func cipherbirdHash(op string, sizes []int, notes string, hash func([]byte) ([]byte, error)) []Bench {
	var out []Bench
	for _, size := range sizes {
		msg := randBytes(size)
		out = append(out, Bench{Lib: libCipherbird, Op: op, Size: size, Notes: notes, Run: func(n int) {
			for i := 0; i < n; i++ {
				d, err := hash(msg)
				must(err, op)
				consume(d)
			}
		}})
	}
	return out
}

func cipherbirdAead(op, notes string, encrypt func(pt, key, aad []byte) ([]byte, error)) []Bench {
	key := randBytes(32)
	var out []Bench
	for _, size := range aeadSizes {
		pt := randBytes(size)
		out = append(out, Bench{Lib: libCipherbird, Op: op, Size: size, Notes: notes, Run: func(n int) {
			for i := 0; i < n; i++ {
				ct, err := encrypt(pt, key, nil)
				must(err, op)
				consume(ct)
			}
		}})
	}
	return out
}

func cipherbirdAesOpen() Bench {
	key := randBytes(32)
	ct, err := cb.AES256GCMEncrypt(randBytes(mib), key, nil)
	must(err, "aes256gcm encrypt")
	return Bench{Lib: libCipherbird, Op: "aes256gcm-open", Size: mib, Notes: cbNote + "; ARMv8 AES instructions (libsodium); input is nonce||ciphertext||tag", Run: func(n int) {
		for i := 0; i < n; i++ {
			pt, err := cb.AES256GCMDecrypt(ct, key, nil)
			must(err, "aes256gcm-open")
			consume(pt)
		}
	}}
}

func cipherbirdArgon2() Bench {
	salt := randBytes(16)
	return Bench{Lib: libCipherbird, Op: "argon2id", Size: argonKeyLen, Notes: cbPortable, Run: func(n int) {
		for i := 0; i < n; i++ {
			k, err := cb.Argon2idDerive(argonPassword, salt, argonKeyLen, argonTime, argonMemKiB*1024)
			must(err, "argon2id")
			consume(k)
		}
	}}
}

// CipherbirdSymmetric lists the hash, MAC, AEAD and KDF operations of the binding.
func CipherbirdSymmetric() []Bench {
	var out []Bench
	out = append(out, cipherbirdHash("sha256", sha256Sizes, cbNote+"; OpenSSL's SHA-256 with the CPU's SHA instructions", cb.SHA256)...)
	out = append(out, cipherbirdHash("sha512", hashSizes, cbNote+"; OpenSSL's SHA-512 with the CPU's SHA instructions", cb.SHA512)...)
	out = append(out, cipherbirdHash("blake2b-256", hashSizes, cbPortable, func(m []byte) ([]byte, error) {
		return cb.Blake2bKeyed(m, nil, 32)
	})...)
	out = append(out, cipherbirdHash("blake3-256", hashSizes, cbNote+"; the official BLAKE3 C library", func(m []byte) ([]byte, error) {
		return cb.Blake3(m, 32)
	})...)
	key := randBytes(32)
	out = append(out, cipherbirdHash("hmac-sha256", []int{1024}, cbNote+"; OpenSSL's SHA-256 with the CPU's SHA instructions", func(m []byte) ([]byte, error) {
		return cb.HmacSHA256(m, key)
	})...)
	out = append(out, cipherbirdAead("xchacha20poly1305", cbAeadNote+"; ChaCha20 in libsodium's portable C on arm64", cb.XChaCha20Encrypt)...)
	out = append(out, cipherbirdAead("aes256gcm", cbAeadNote+"; ARMv8 AES instructions (libsodium)", cb.AES256GCMEncrypt)...)
	out = append(out, cipherbirdAesOpen(), cipherbirdArgon2())
	return out
}
