package main

import (
	"bufio"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
)

// Record is one line of bench/results/raw/go.jsonl, as bench/README.md fixes it.
type Record struct {
	Harness    string   `json:"harness"`
	Lang       string   `json:"lang"`
	Lib        string   `json:"lib"`
	LibVersion string   `json:"lib_version"`
	Op         string   `json:"op"`
	Size       int      `json:"size"`
	Iters      int      `json:"iters"`
	NsPerOp    float64  `json:"ns_per_op"`
	MBPerS     *float64 `json:"mb_per_s"`
	Notes      string   `json:"notes"`
}

// NewRecord turns a measured bench into a record.
func NewRecord(b Bench, version string, r Result) Record {
	rec := Record{
		Harness: "go", Lang: "go", Lib: b.Lib, LibVersion: version,
		Op: b.Op, Size: b.Size, Iters: r.Iters,
		NsPerOp: math.Round(r.NsPerOp*10) / 10, Notes: b.Notes,
	}
	if b.Size > 0 {
		mb := math.Round(float64(b.Size)/r.NsPerOp*1000*10) / 10
		rec.MBPerS = &mb
	}
	return rec
}

// WriteRecords writes one JSON object per line to path, replacing the file.
func WriteRecords(path string, records []Record) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	enc := json.NewEncoder(w)
	for _, r := range records {
		if err := enc.Encode(r); err != nil {
			f.Close()
			return err
		}
	}
	if err := w.Flush(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
