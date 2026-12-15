package cipherbird

/*
#include "cipherbird_c.h"
*/
import "C"

import (
	"errors"
	"strings"
)

// ZstdFlags selects the policy of [ZstdDecompress].
type ZstdFlags uint32

const (
	// ZstdOneFrame requires src to be exactly one zstd frame: a second frame
	// or a skippable frame anywhere is refused with [ErrZstdFrameCount].
	ZstdOneFrame ZstdFlags = C.CIPHERBIRD_ZSTD_ONE_FRAME
	// ZstdRequireContentSize requires every frame to declare its content
	// size, refusing one that does not with [ErrZstdNoContentSize].
	ZstdRequireContentSize ZstdFlags = C.CIPHERBIRD_ZSTD_REQUIRE_CONTENT_SIZE
)

// The refusals of [ZstdDecompress]; test them with errors.Is. The error
// returned is an [*Error] whose Status is the engine's (StatusArgument,
// StatusFormat, StatusLimit, StatusUnavailable or StatusNoMem) and which
// also matches one of these.
var (
	ErrZstdArgument      = errors.New("cipherbird: zstd argument out of range")
	ErrZstdMalformed     = errors.New("cipherbird: zstd input is malformed")
	ErrZstdTooLarge      = errors.New("cipherbird: zstd output exceeds the maximum")
	ErrZstdNoContentSize = errors.New("cipherbird: zstd frame declares no content size")
	ErrZstdTrailingData  = errors.New("cipherbird: bytes follow the last zstd frame")
	ErrZstdFrameCount    = errors.New("cipherbird: zstd input is not exactly one frame")
	ErrZstdDictionary    = errors.New("cipherbird: zstd frame needs a dictionary")
	ErrZstdInternal      = errors.New("cipherbird: zstd decoder out of memory")
)

// ZstdDecompress decompresses src, zstd frames (RFC 8878), into at most
// maxOutput bytes with the engine's zstd decoder. Every frame header is
// checked before anything is decoded, so a frame that declares more than
// maxOutput costs nothing; a frame that declares no size is decoded into a
// buffer of at most maxOutput bytes, and no more than its blocks can hold
// (128 KiB each). A cipherpack chunk body is read with
// [ZstdOneFrame] and maxOutput set to the file's chunk_size.
func ZstdDecompress(src []byte, maxOutput int, flags ZstdFlags) ([]byte, error) {
	if maxOutput < 0 {
		return nil, goError(StatusArgument, ErrZstdArgument)
	}
	b, err := callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_zstd_decompress(u8(src), C.size_t(len(src)), C.size_t(maxOutput), C.uint32_t(flags), out)
	})
	if err != nil {
		return nil, zstdErr(err)
	}
	if b == nil {
		b = []byte{}
	}
	return b, nil
}

// zstdErr attaches the matching ErrZstd* value to an engine error. The
// format refusals share StatusFormat, so the engine's message tells them
// apart.
func zstdErr(err error) error {
	e, ok := err.(*Error)
	if !ok {
		return err
	}
	switch e.Status {
	case StatusArgument:
		return withLegacy(err, ErrZstdArgument)
	case StatusLimit:
		return withLegacy(err, ErrZstdTooLarge)
	case StatusUnavailable:
		return withLegacy(err, ErrZstdDictionary)
	case StatusNoMem:
		return withLegacy(err, ErrZstdInternal)
	case StatusFormat:
		switch {
		case strings.Contains(e.Message, "follows the last frame"):
			return withLegacy(err, ErrZstdTrailingData)
		case strings.Contains(e.Message, "not exactly one"):
			return withLegacy(err, ErrZstdFrameCount)
		case strings.Contains(e.Message, "no content size"):
			return withLegacy(err, ErrZstdNoContentSize)
		}
		return withLegacy(err, ErrZstdMalformed)
	}
	return err
}
