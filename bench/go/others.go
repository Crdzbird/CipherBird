package main

import (
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/zeebo/blake3"
)

// Blake3 lists the operations of github.com/zeebo/blake3, the BLAKE3 module
// with the most importers on pkg.go.dev.
func Blake3() []Bench {
	return digestBenches(libBlake3, "pure Go on arm64 (its SIMD assembly is amd64 only)", "blake3-256", hashSizes, func(m []byte) byte {
		d := blake3.Sum256(m)
		return d[0]
	})
}

// Secp256k1 lists the operations of the decred secp256k1 module, the pure
// Go secp256k1 most Go projects use.
func Secp256k1() []Bench {
	key, err := secp256k1.GeneratePrivateKey()
	must(err, "secp256k1 keygen")
	digest := randBytes(32)
	return []Bench{
		loop(libSecp256k1, "secp256k1-sign", 32, "pure Go; ecdsa.SignCompact, recoverable 65-byte signature, RFC 6979 nonces; parsed key", func() {
			consume(ecdsa.SignCompact(key, digest, false))
		}),
	}
}
