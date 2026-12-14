/**
 * The definitions of crypto::stego::codec (cipherbird/detail/codecs.hpp).
 * Include this file in exactly one translation unit; src/codecs.cpp does.
 * The vendored codecs are compiled with internal linkage, so a program that
 * links its own stb_image or dr_flac sees no duplicate symbol.
 */

#include "codecs.hpp"

#include <cstring>
#include <memory>

#define STB_IMAGE_IMPLEMENTATION
#define STB_IMAGE_STATIC
#define STBI_ONLY_PNG
#define STBI_ONLY_JPEG
#define STBI_ONLY_BMP
#define STBI_ONLY_GIF
#define STBI_NO_STDIO
#define STB_IMAGE_WRITE_IMPLEMENTATION
#define STB_IMAGE_WRITE_STATIC
#define STBI_WRITE_NO_STDIO
#define DR_FLAC_IMPLEMENTATION
#define DR_FLAC_NO_STDIO
#define DRFLAC_API     static
#define DRFLAC_PRIVATE static

#if defined(__clang__)
#  pragma clang diagnostic push
#  pragma clang diagnostic ignored "-Wunused-function"
#  pragma clang diagnostic ignored "-Wunused-parameter"
#  pragma clang diagnostic ignored "-Wsign-compare"
#  pragma clang diagnostic ignored "-Wmissing-field-initializers"
#elif defined(__GNUC__)
#  pragma GCC diagnostic push
#  pragma GCC diagnostic ignored "-Wunused-function"
#  pragma GCC diagnostic ignored "-Wunused-parameter"
#  pragma GCC diagnostic ignored "-Wsign-compare"
#  pragma GCC diagnostic ignored "-Wmissing-field-initializers"
#endif
#include "../third_party/stb_image.h"
#include "../third_party/stb_image_write.h"
#include "../third_party/dr_flac.h"
#if defined(__clang__)
#  pragma clang diagnostic pop
#elif defined(__GNUC__)
#  pragma GCC diagnostic pop
#endif

namespace crypto::stego::codec {

bool image_info(const uint8_t* data, int len, int* width, int* height, int* channels) {
    return stbi_info_from_memory(data, len, width, height, channels) != 0;
}

uint8_t* image_load(const uint8_t* data, int len, int* width, int* height,
                    int* channels, int desired_channels) {
    return stbi_load_from_memory(data, len, width, height, channels, desired_channels);
}

void image_free(void* pixels) {
    stbi_image_free(pixels);
}

const char* image_failure_reason() {
    return stbi_failure_reason();
}

int write_png(WriteFn fn, void* context, int width, int height, int channels,
              const void* pixels, int stride_bytes) {
    return stbi_write_png_to_func(fn, context, width, height, channels, pixels, stride_bytes);
}

int write_jpg(WriteFn fn, void* context, int width, int height, int channels,
              const void* pixels, int quality) {
    return stbi_write_jpg_to_func(fn, context, width, height, channels, pixels, quality);
}

namespace {

struct FlacMemory {
    const uint8_t* data;
    std::size_t    size;
    std::size_t    pos;
};

size_t flac_read(void* user, void* out, size_t want) {
    auto* mem = static_cast<FlacMemory*>(user);
    const size_t remaining = mem->size - mem->pos;
    const size_t n = want < remaining ? want : remaining;
    std::memcpy(out, mem->data + mem->pos, n);
    mem->pos += n;
    return n;
}

drflac_bool32 flac_seek(void* user, int offset, drflac_seek_origin origin) {
    auto* mem = static_cast<FlacMemory*>(user);
    size_t base = mem->pos;
    if (origin == DRFLAC_SEEK_SET) base = 0;
    if (origin == DRFLAC_SEEK_END) base = mem->size;
    const size_t next = base + static_cast<size_t>(offset);
    if (next > mem->size) return DRFLAC_FALSE;
    mem->pos = next;
    return DRFLAC_TRUE;
}

drflac_bool32 flac_tell(void* user, drflac_int64* cursor) {
    *cursor = static_cast<drflac_int64>(static_cast<FlacMemory*>(user)->pos);
    return DRFLAC_TRUE;
}

struct FlacCloser {
    void operator()(drflac* f) const noexcept { drflac_close(f); }
};

}

FlacStatus decode_flac_s16(const uint8_t* data, std::size_t size,
                           uint64_t max_samples, FlacPcm& out) {
    FlacMemory mem{ data, size, 0 };
    std::unique_ptr<drflac, FlacCloser> flac(
        drflac_open(flac_read, flac_seek, flac_tell, &mem, nullptr));
    if (!flac) return FlacStatus::not_flac;
    if (flac->channels == 0) return FlacStatus::zero_channels;
    const drflac_uint64 total = flac->totalPCMFrameCount * flac->channels;
    if (total == 0 || total > max_samples) return FlacStatus::sample_count_out_of_range;

    out.channels    = static_cast<uint16_t>(flac->channels);
    out.sample_rate = flac->sampleRate;
    out.samples.assign(static_cast<std::size_t>(total), 0);
    const drflac_uint64 frames =
        drflac_read_pcm_frames_s16(flac.get(), flac->totalPCMFrameCount, out.samples.data());
    if (frames == 0) return FlacStatus::no_samples;
    out.samples.resize(static_cast<std::size_t>(frames * out.channels));
    return FlacStatus::ok;
}

}
