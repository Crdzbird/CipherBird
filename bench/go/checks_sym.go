package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"

	cb "github.com/Crdzbird/CipherBird/bridge/bindings/go/v2/cipherbird"
	"github.com/zeebo/blake3"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/chacha20poly1305"
)

const sha256Abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

func same(what string, a, b []byte) {
	if !bytes.Equal(a, b) {
		fail("check %s: %x != %x", what, a, b)
	}
}

func checkHashes() {
	cbAbc, err := cb.SHA256([]byte("abc"))
	must(err, "cipherbird sha256")
	stdAbc := sha256.Sum256([]byte("abc"))
	want, _ := hex.DecodeString(sha256Abc)
	same("cipherbird sha256(abc)", cbAbc, want)
	same("stdlib sha256(abc)", stdAbc[:], want)
	msg, key := randBytes(1000), randBytes(32)
	s512, err := cb.SHA512(msg)
	must(err, "cipherbird sha512")
	std512 := sha512.Sum512(msg)
	same("sha512 cipherbird vs stdlib", s512, std512[:])
	b2, err := cb.Blake2bKeyed(msg, nil, 32)
	must(err, "cipherbird blake2b-256")
	x2 := blake2b.Sum256(msg)
	same("blake2b-256 cipherbird vs x/crypto", b2, x2[:])
	b3, err := cb.Blake3(msg, 32)
	must(err, "cipherbird blake3")
	z3 := blake3.Sum256(msg)
	same("blake3-256 cipherbird vs zeebo/blake3", b3, z3[:])
	mac, err := cb.HmacSHA256(msg, key)
	must(err, "cipherbird hmac-sha256")
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	same("hmac-sha256 cipherbird vs stdlib", mac, m.Sum(nil))
	salt := randBytes(16)
	ka, err := cb.Argon2idDerive(argonPassword, salt, argonKeyLen, argonTime, argonMemKiB*1024)
	must(err, "cipherbird argon2id")
	kx := argon2.IDKey([]byte(argonPassword), salt, argonTime, argonMemKiB, argonThreads, argonKeyLen)
	same("argon2id cipherbird vs x/crypto (t=3, m=64 MiB, p=1)", ka, kx)
}

func checkAeads() {
	key, pt := randBytes(32), randBytes(1000)
	ct, err := cb.XChaCha20Encrypt(pt, key, nil)
	must(err, "cipherbird xchacha encrypt")
	back, err := cb.XChaCha20Decrypt(ct, key, nil)
	must(err, "cipherbird xchacha decrypt")
	same("cipherbird xchacha20poly1305 round trip", back, pt)
	xa, err := chacha20poly1305.NewX(key)
	must(err, "x/crypto NewX")
	back, err = xa.Open(nil, ct[:24], ct[24:], nil)
	must(err, "x/crypto opens cipherbird's xchacha20poly1305 output")
	same("xchacha20poly1305 cipherbird to x/crypto", back, pt)
	sealed := sealRandomNonce(xa, pt)
	back, err = xa.Open(nil, sealed[:24], sealed[24:], nil)
	must(err, "x/crypto xchacha20poly1305 round trip")
	same("x/crypto xchacha20poly1305 round trip", back, pt)
	ia, err := chacha20poly1305.New(key)
	must(err, "x/crypto New")
	sealed = sealRandomNonce(ia, pt)
	back, err = ia.Open(nil, sealed[:12], sealed[12:], nil)
	must(err, "x/crypto chacha20poly1305 round trip")
	same("x/crypto chacha20poly1305 round trip", back, pt)
	ct, err = cb.AES256GCMEncrypt(pt, key, nil)
	must(err, "cipherbird aes256gcm encrypt")
	back, err = cb.AES256GCMDecrypt(ct, key, nil)
	must(err, "cipherbird aes256gcm decrypt")
	same("cipherbird aes256gcm round trip", back, pt)
	gcm := newRandomNonceGCM(key)
	back, err = gcm.Open(nil, nil, ct, nil)
	must(err, "stdlib opens cipherbird's aes256gcm output")
	same("aes256gcm cipherbird to stdlib", back, pt)
	back, err = cb.AES256GCMDecrypt(gcm.Seal(nil, nil, pt, nil), key, nil)
	must(err, "cipherbird opens stdlib's aes256gcm output")
	same("aes256gcm stdlib to cipherbird", back, pt)
}
