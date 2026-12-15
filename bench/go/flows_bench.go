package main

import "encoding/hex"

// merkleZeroRoot is the tree root of 1024 leaves of 64 zero bytes.
const merkleZeroRoot = "6cf04127db05441cd833107a52be852868890e4317e6a02ab47683aa75964220"

const flowBackup = 16 * mib

type flowLibrary struct {
	lib   string
	notes string
	stack FlowStack
}

func flowLibraries() []flowLibrary {
	return []flowLibrary{
		{libCipherbird, cbFlowNote, newCipherbirdStack()},
		{libStdStack, stdFlowNote, newStdlibStack()},
	}
}

// checkFlows stops the run unless every stack round-trips each step, rejects
// another message's signature and computes the known tree root.
func checkFlows() {
	root, err := hex.DecodeString(merkleZeroRoot)
	must(err, "merkle root constant")
	for _, l := range flowLibraries() {
		s, what := l.stack, l.lib+" flow "
		key, msg, other := randBytes(32), randBytes(1024), randBytes(1024)
		same(what+"seal and open", s.Open(key, s.Seal(key, msg)), msg)
		ct, shared := s.Encaps()
		same(what+"kem both sides", s.Decaps(ct), shared)
		mustTrue(len(shared) == 32, what+"kem key size")
		sig := s.Sign(msg)
		mustTrue(s.Verify(msg, sig) && !s.Verify(other, sig), what+"ed25519")
		sig = s.SignP256(msg)
		mustTrue(s.VerifyP256(msg, sig) && !s.VerifyP256(other, sig), what+"p256")
		data := randBytes(4 * flowChunk)
		same(what+"backup restores", flowEncryptedBackup(s, key, data), data)
		same(what+"merkle root", flowMerkleRoot(s, make([]byte, flowLeaves*flowLeaf)), root)
	}
	checkFlowsInterop()
}

// checkFlowsInterop stops the run unless the stacks derive the same key and
// open each other's messages, which shows they do the same work.
func checkFlowsInterop() {
	cb, std := newCipherbirdStack(), newStdlibStack()
	password, salt, msg := flowPassword(), randBytes(16), randBytes(1024)
	key := cb.Derive(password, salt)
	same("flow argon2id cipherbird vs "+libStdStack, key, std.Derive(password, salt))
	same("flow "+libStdStack+" opens cipherbird's message", std.Open(key, cb.Seal(key, msg)), msg)
	same("flow cipherbird opens "+libStdStack+"'s message", cb.Open(key, std.Seal(key, msg)), msg)
}

// flowPassword is 32 random printable bytes: the engine takes passwords as C
// strings, so a raw random one could hold a NUL byte it rejects.
func flowPassword() []byte {
	return []byte(hex.EncodeToString(randBytes(16)))
}

// Flows lists the whole workflows of bench/README.md for every stack, over
// the same inputs.
func Flows() []Bench {
	password, salt, file := flowPassword(), randBytes(16), randBytes(mib)
	key, msg, token := randBytes(32), randBytes(1024), randBytes(256)
	data, leaves := randBytes(flowBackup), randBytes(flowLeaves*flowLeaf)
	var out []Bench
	for _, l := range flowLibraries() {
		s := l.stack
		add := func(op string, size int, body func()) {
			out = append(out, loop(l.lib, op, size, l.notes, body))
		}
		add("flow-signed-message", 1024, func() { flowSignedMessage(s, key, msg) })
		add("flow-pq-message", 1024, func() { flowPQMessage(s, msg) })
		add("flow-token-es256", 256, func() { flowTokenES256(s, token) })
		add("flow-password-file", mib, func() { flowPasswordFile(s, password, salt, file) })
		add("flow-encrypted-backup", flowBackup, func() { consume(flowEncryptedBackup(s, key, data)) })
		add("flow-merkle-tree", flowLeaves*flowLeaf, func() { consume(flowMerkleRoot(s, leaves)) })
		request := s.Seal(key, msg)
		out = append(out, Bench{Lib: l.lib, Op: "flow-parallel-api", Size: 1024, Notes: l.notes, Run: func(n int) {
			flowParallel(s, key, request, n)
		}})
	}
	return out
}
