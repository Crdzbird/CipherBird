#pragma once

/**
 * crypto::stego::codec: the image and FLAC codecs behind steganography.
 *
 * stb_image, stb_image_write and dr_flac are compiled once, in
 * src/codecs.cpp, instead of being expanded in every translation unit that
 * includes a stego header. The CMake target crypto::cipherbird adds that
 * file to every target that links it; a build without CMake compiles
 * src/codecs.cpp, or includes cipherbird/detail/codecs_impl.ipp in exactly
 * one translation unit.
 */

#include <cstddef>
#include <cstdint>
#include <vector>

namespace crypto::stego::codec {

/** Receives encoded bytes from write_png and write_jpg. */
using WriteFn = void (*)(void* context, void* data, int size);

/** Reads the size and channel count of a PNG, JPEG, BMP or GIF image
 *  without decoding it. Returns false when the bytes are not one. */
bool image_info(const uint8_t* data, int len, int* width, int* height, int* channels);

/** Decodes a PNG, JPEG, BMP or GIF image to 8-bit pixels with
 *  desired_channels per pixel (0 keeps the image's own). Returns NULL on
 *  failure; free the result with image_free. */
uint8_t* image_load(const uint8_t* data, int len, int* width, int* height,
                    int* channels, int desired_channels);

/** Frees pixels returned by image_load. Accepts NULL. */
void image_free(void* pixels);

/** Why the last image_info or image_load on this thread failed. */
const char* image_failure_reason();

/** Encodes 8-bit pixels as PNG through fn. Returns 0 on failure. */
int write_png(WriteFn fn, void* context, int width, int height, int channels,
              const void* pixels, int stride_bytes);

/** Encodes 8-bit pixels as baseline JPEG through fn. Returns 0 on failure. */
int write_jpg(WriteFn fn, void* context, int width, int height, int channels,
              const void* pixels, int quality);

/** Outcome of decode_flac_s16. */
enum class FlacStatus {
    ok,
    not_flac,
    zero_channels,
    sample_count_out_of_range,
    no_samples,
};

/** Interleaved 16-bit PCM decoded from a FLAC stream. */
struct FlacPcm {
    uint16_t             channels    = 0;
    uint32_t             sample_rate = 0;
    std::vector<int16_t> samples;
};

/** Decodes a whole FLAC stream held in memory. The channel count and the
 *  frame count come from the stream, so a stream claiming no channels or
 *  more than max_samples samples is refused before anything is allocated. */
FlacStatus decode_flac_s16(const uint8_t* data, std::size_t size,
                           uint64_t max_samples, FlacPcm& out);

}
