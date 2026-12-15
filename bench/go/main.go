// Command bench-go times CipherBird's Go binding against the Go standard
// library, golang.org/x/crypto, Cloudflare CIRCL, zeebo/blake3 and decred
// secp256k1, and writes the records bench/README.md describes.
package main

import (
	"flag"
	"fmt"
	"os"
)

func main() {
	quick := flag.Bool("quick", false, "about 0.1 s per operation instead of the full rules")
	out := flag.String("out", "", "the JSON lines file to write")
	engine := flag.String("engine", os.Getenv("CIPHERBIRD_LIBRARY"), "the engine the binary must have loaded")
	flag.Parse()
	if *out == "" || *engine == "" {
		fail("usage: bench-go [-quick] -out FILE -engine LIBRARY")
	}
	loaded := CheckEngine(*engine)
	fmt.Fprintf(os.Stderr, "engine %s\n", loaded)
	CheckAll()
	fmt.Fprintln(os.Stderr, "correctness checks passed")
	plan := FullPlan
	if *quick {
		plan = QuickPlan
	}
	versions := Versions()
	var records []Record
	for _, group := range []func() []Bench{allBenches, Flows} {
		for _, b := range group() {
			r := Measure(plan, b.Run)
			rec := NewRecord(b, versions[b.Lib], r)
			fmt.Fprintf(os.Stderr, "%-20s %-28s %8d %14.1f ns\n", b.Lib, b.Op, b.Size, rec.NsPerOp)
			records = append(records, rec)
		}
	}
	must(WriteRecords(*out, records), "write "+*out)
	fmt.Fprintf(os.Stderr, "wrote %d records to %s\n", len(records), *out)
}

// allBenches lists the single operations. The workflows are built after they
// ran, so their 16 MiB input does not change how often the collector runs.
func allBenches() []Bench {
	var all []Bench
	for _, group := range [][]Bench{
		CipherbirdSymmetric(), StdlibSymmetric(), XCrypto(), Blake3(),
		CipherbirdAsymmetric(), StdlibAsymmetric(), Circl(), Secp256k1(),
	} {
		all = append(all, group...)
	}
	return all
}
