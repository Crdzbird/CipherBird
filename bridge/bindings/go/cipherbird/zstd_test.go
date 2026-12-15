package cipherbird

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

type zstdVector struct {
	Name         string `json:"name"`
	Frame        string `json:"frame"`
	Flags        uint32 `json:"flags"`
	MaxOutput    int    `json:"max_output"`
	Result       string `json:"result"`
	OutputLen    int    `json:"output_len"`
	OutputSHA256 string `json:"output_sha256"`
}

var zstdResults = map[error]string{
	ErrZstdMalformed:     "malformed",
	ErrZstdTooLarge:      "too_large",
	ErrZstdNoContentSize: "no_content_size",
	ErrZstdTrailingData:  "trailing_data",
	ErrZstdFrameCount:    "frame_count",
	ErrZstdDictionary:    "dictionary",
}

var zstdStatuses = map[string]Status{
	"malformed":       StatusFormat,
	"too_large":       StatusLimit,
	"no_content_size": StatusFormat,
	"trailing_data":   StatusFormat,
	"frame_count":     StatusFormat,
	"dictionary":      StatusUnavailable,
}

func zstdResult(err error) string {
	for sentinel, name := range zstdResults {
		if errors.Is(err, sentinel) {
			return name
		}
	}
	return ""
}

// TestZstdVectors runs every vector of tests/vectors/zstd: frames from the
// reference zstd tool, crafted refusals with two decompression bombs, and
// the zstd chunks of ojo's cipherpack golden files.
func TestZstdVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../../tests/vectors/zstd/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Vectors []zstdVector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Vectors) < 40 {
		t.Fatalf("expected the full vector set, got %d", len(doc.Vectors))
	}
	for _, v := range doc.Vectors {
		src, err := hex.DecodeString(v.Frame)
		if err != nil {
			t.Fatal(err)
		}
		out, err := ZstdDecompress(src, v.MaxOutput, ZstdFlags(v.Flags))
		got := "ok"
		if err != nil {
			got = zstdResult(err)
		}
		if got != v.Result {
			t.Errorf("%s: got %q (%v), want %q", v.Name, got, err, v.Result)
			continue
		}
		if err != nil {
			var e *Error
			if !errors.As(err, &e) || e.Status != zstdStatuses[got] {
				t.Errorf("%s: %v is not a %v", v.Name, err, zstdStatuses[got])
			}
			continue
		}
		sum := sha256.Sum256(out)
		if len(out) != v.OutputLen || hex.EncodeToString(sum[:]) != v.OutputSHA256 {
			t.Errorf("%s: output differs (%d bytes)", v.Name, len(out))
		}
	}
}

func TestZstdArguments(t *testing.T) {
	if _, err := ZstdDecompress(nil, -1, 0); !errors.Is(err, ErrZstdArgument) {
		t.Errorf("negative maximum: %v", err)
	}
	if _, err := ZstdDecompress(nil, 16, ZstdFlags(4)); !errors.Is(err, ErrZstdArgument) {
		t.Errorf("unknown flag: %v", err)
	}
	if _, err := ZstdDecompress(nil, 16, 0); !errors.Is(err, ErrZstdMalformed) {
		t.Errorf("empty input: %v", err)
	}
	empty := []byte{0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x00, 0x01, 0x00, 0x00}
	out, err := ZstdDecompress(empty, 0, ZstdOneFrame|ZstdRequireContentSize)
	if err != nil || out == nil || len(out) != 0 {
		t.Errorf("empty frame: %v %v", out, err)
	}
}
