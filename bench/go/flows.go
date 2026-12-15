package main

import "sync"

const (
	flowThreads = 8
	flowLeaves  = 1024
	flowLeaf    = 64
	flowChunk   = 64 << 10
)

// FlowStack is what the workflows of bench/README.md need from a library, or
// from libraries an application combines. Every result is a fresh value, the
// AEAD key is set on every call and a failed operation stops the run.
type FlowStack interface {
	Derive(password, salt []byte) []byte
	Seal(key, msg []byte) []byte
	Open(key, sealed []byte) []byte
	SHA256(msg []byte) [32]byte
	Sign(msg []byte) []byte
	Verify(msg, sig []byte) bool
	Encaps() (ct, key []byte)
	Decaps(ct []byte) []byte
	SignP256(msg []byte) []byte
	VerifyP256(msg, sig []byte) bool
}

// flowPasswordFile derives a key from a password and encrypts the file, then
// derives the key again and decrypts.
func flowPasswordFile(s FlowStack, password, salt, file []byte) {
	sealed := s.Seal(s.Derive(password, salt), file)
	back := s.Open(s.Derive(password, salt), sealed)
	mustTrue(len(back) == len(file), "flow-password-file")
	consume(back)
}

// flowSignedMessage encrypts and signs a message, then verifies and decrypts it.
func flowSignedMessage(s FlowStack, key, msg []byte) {
	sealed := s.Seal(key, msg)
	sig := s.Sign(sealed)
	mustTrue(s.Verify(sealed, sig), "flow-signed-message verify")
	back := s.Open(key, sealed)
	mustTrue(len(back) == len(msg), "flow-signed-message open")
	consume(back)
}

// flowPQMessage is the signed message under a fresh key from the hybrid KEM.
func flowPQMessage(s FlowStack, msg []byte) {
	ct, key := s.Encaps()
	sealed := s.Seal(key, msg)
	sig := s.Sign(sealed)
	mustTrue(s.Verify(sealed, sig), "flow-pq-message verify")
	back := s.Open(s.Decaps(ct), sealed)
	mustTrue(len(back) == len(msg), "flow-pq-message open")
	consume(back)
}

// flowTokenES256 signs a token with ECDSA P-256 and verifies it.
func flowTokenES256(s FlowStack, token []byte) {
	mustTrue(s.VerifyP256(token, s.SignP256(token)), "flow-token-es256")
}

// flowEncryptedBackup encrypts data in chunks, hashes and signs the archive,
// then checks the signature and returns the restored data.
func flowEncryptedBackup(s FlowStack, key, data []byte) []byte {
	chunks := len(data) / flowChunk
	archive := make([]byte, 0, len(data)+chunks*64)
	for i := range chunks {
		archive = append(archive, s.Seal(key, data[i*flowChunk:(i+1)*flowChunk])...)
	}
	digest := s.SHA256(archive)
	sig := s.Sign(digest[:])
	again := s.SHA256(archive)
	mustTrue(s.Verify(again[:], sig), "flow-encrypted-backup verify")
	sealed := len(archive) / chunks
	restored := make([]byte, 0, len(data))
	for i := range chunks {
		restored = append(restored, s.Open(key, archive[i*sealed:(i+1)*sealed])...)
	}
	mustTrue(len(restored) == len(data), "flow-encrypted-backup restore")
	return restored
}

// flowMerkleRoot returns the root of the binary SHA-256 tree over the leaves.
func flowMerkleRoot(s FlowStack, leaves []byte) []byte {
	level := make([]byte, 0, len(leaves)/2)
	for i := 0; i < len(leaves); i += flowLeaf {
		d := s.SHA256(leaves[i : i+flowLeaf])
		level = append(level, d[:]...)
	}
	for len(level) > 32 {
		next := make([]byte, 0, len(level)/2)
		for i := 0; i < len(level); i += 64 {
			d := s.SHA256(level[i : i+64])
			next = append(next, d[:]...)
		}
		level = next
	}
	return level
}

// flowRequest serves one API request: decrypt it, hash it, encrypt and sign
// the answer.
func flowRequest(s FlowStack, key, request []byte) byte {
	body := s.Open(key, request)
	digest := s.SHA256(body)
	answer := s.Seal(key, body)
	sig := s.Sign(answer)
	return digest[0] ^ sig[0]
}

// flowParallel shares n requests between flowThreads goroutines.
func flowParallel(s FlowStack, key, request []byte, n int) {
	var sinks [flowThreads]byte
	var wg sync.WaitGroup
	for t := range flowThreads {
		mine := n / flowThreads
		if t < n%flowThreads {
			mine++
		}
		wg.Go(func() {
			var local byte
			for range mine {
				local ^= flowRequest(s, key, request)
			}
			sinks[t] = local
		})
	}
	wg.Wait()
	consumeAll(sinks[:])
}

func consumeAll(b []byte) {
	for _, x := range b {
		sink ^= x
	}
}
