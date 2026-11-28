package cipherbird

/*
#include "cipherbird_c.h"
*/
import "C"

import (
	"errors"
	"fmt"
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

// The refusals of [ZstdDecompress], one per engine return code; test them
// with errors.Is.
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
		return nil, ErrZstdArgument
	}
	var out C.CryptoBuffer
	rc := C.cipherbird_zstd_decompress(u8(src), C.size_t(len(src)), C.size_t(maxOutput), C.uint32_t(flags), &out)
	if rc != C.CIPHERBIRD_ZSTD_OK {
		C.cipherbird_buffer_free(&out)
		return nil, zstdErr(rc)
	}
	b := goBytes(out)
	if b == nil {
		b = []byte{}
	}
	return b, nil
}

func zstdErr(rc C.int) error {
	switch rc {
	case C.CIPHERBIRD_ZSTD_ERR_ARGUMENT:
		return ErrZstdArgument
	case C.CIPHERBIRD_ZSTD_ERR_MALFORMED:
		return ErrZstdMalformed
	case C.CIPHERBIRD_ZSTD_ERR_TOO_LARGE:
		return ErrZstdTooLarge
	case C.CIPHERBIRD_ZSTD_ERR_NO_CONTENT_SIZE:
		return ErrZstdNoContentSize
	case C.CIPHERBIRD_ZSTD_ERR_TRAILING_DATA:
		return ErrZstdTrailingData
	case C.CIPHERBIRD_ZSTD_ERR_FRAME_COUNT:
		return ErrZstdFrameCount
	case C.CIPHERBIRD_ZSTD_ERR_DICTIONARY:
		return ErrZstdDictionary
	case C.CIPHERBIRD_ZSTD_ERR_INTERNAL:
		return ErrZstdInternal
	default:
		return fmt.Errorf("cipherbird: zstd decompression failed with code %d", int(rc))
	}
}
