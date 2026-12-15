module github.com/Crdzbird/CipherBird/bench/go

go 1.27.4

replace github.com/Crdzbird/CipherBird/bridge/bindings/go/v2 => ../../bridge/bindings/go

require (
	github.com/Crdzbird/CipherBird/bridge/bindings/go/v2 v2.0.0-00010101000000-000000000000
	github.com/cloudflare/circl v1.6.5
	github.com/decred/dcrd/dcrec/secp256k1/v4 v4.4.1
	github.com/zeebo/blake3 v0.3.0
	golang.org/x/crypto v0.61.0
)

require golang.org/x/sys v0.51.0 // indirect
