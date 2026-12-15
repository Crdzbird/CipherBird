package main

import (
	"crypto/rand"
	"fmt"
	"os"
)

// Bench is one timed operation: Run performs n iterations of it.
type Bench struct {
	Lib   string
	Op    string
	Size  int
	Notes string
	Run   func(n int)
}

const mib = 1 << 20

// loop times body once per iteration.
func loop(lib, op string, size int, notes string, body func()) Bench {
	return Bench{Lib: lib, Op: op, Size: size, Notes: notes, Run: func(n int) {
		for i := 0; i < n; i++ {
			body()
		}
	}}
}

// digestBenches times a one-shot hash whose digest stays on the stack; sum
// returns its first byte so the work cannot be optimised away.
func digestBenches(lib, notes, op string, sizes []int, sum func([]byte) byte) []Bench {
	var out []Bench
	for _, size := range sizes {
		msg := randBytes(size)
		out = append(out, Bench{Lib: lib, Op: op, Size: size, Notes: notes, Run: func(n int) {
			for i := 0; i < n; i++ {
				sink ^= sum(msg)
			}
		}})
	}
	return out
}

var (
	hashSizes   = []int{1024, mib}
	sha256Sizes = []int{64, 1024, mib}
	aeadSizes   = []int{64, 1024, mib}
)

const (
	argonTime    = 3
	argonMemKiB  = 65536
	argonThreads = 1
	argonKeyLen  = 32
)

var argonPassword = "correct horse battery staple"

var sink byte

func consume(b []byte) {
	if len(b) > 0 {
		sink ^= b[0]
	}
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		fail("crypto/rand: %v", err)
	}
	return b
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "bench/go: "+format+"\n", args...)
	os.Exit(1)
}

func must(err error, what string) {
	if err != nil {
		fail("%s: %v", what, err)
	}
}

func mustTrue(ok bool, what string) {
	if !ok {
		fail("%s failed", what)
	}
}
