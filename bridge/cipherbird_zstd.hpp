/**
 * cipherbird_zstd_decompress: the official zstd decoder (third_party/zstd,
 * zstd 1.6.0's single-file decompressor) behind an output bound and a
 * frame-by-frame policy check.
 *
 * Included once, at the end of cipherbird_c.cpp, so that every build of the
 * engine (CMake, the self-contained and static scripts, Emscripten) compiles
 * it without a second translation unit. zstd's macros stay confined to the
 * tail of that file. zstd_names.h gives zstd's C symbols a cbzstd_ prefix and
 * the rest compile with C++ linkage, so the static engines export no symbol a
 * separately linked zstd also defines.
 */
#ifndef CIPHERBIRD_ZSTD_HPP
#define CIPHERBIRD_ZSTD_HPP

#include "../third_party/zstd/zstd_names.h"

#if defined(__GNUC__) || defined(__clang__)
#  define ZSTDLIB_VISIBLE __attribute__((visibility("hidden")))
#  define ZSTDERRORLIB_VISIBLE __attribute__((visibility("hidden")))
#else
#  define ZSTDLIB_VISIBLE
#  define ZSTDERRORLIB_VISIBLE
#endif

#if defined(__clang__)
#  pragma clang diagnostic push
#  pragma clang diagnostic ignored "-Wmacro-redefined"
#  pragma clang diagnostic ignored "-Wunused-function"
#elif defined(__GNUC__)
#  pragma GCC diagnostic push
#  pragma GCC diagnostic ignored "-Wunused-function"
#endif
#include "../third_party/zstd/zstddeclib.c"
#if defined(__clang__)
#  pragma clang diagnostic pop
#elif defined(__GNUC__)
#  pragma GCC diagnostic pop
#endif

namespace {

constexpr uint32_t kZstdKnownFlags =
    CIPHERBIRD_ZSTD_ONE_FRAME | CIPHERBIRD_ZSTD_REQUIRE_CONTENT_SIZE;

/** One frame of the input as the header walk sees it. */
struct ZstdFrame {
    size_t size = 0;
    bool skippable = false;
    bool sized = false;
    unsigned long long content = 0;
};

/** True when p (n bytes) starts with a zstd or a skippable frame magic. */
bool zstd_starts_frame(const uint8_t* p, size_t n, bool* skippable) {
    if (n < 4) return false;
    const uint32_t magic = static_cast<uint32_t>(p[0])
        | (static_cast<uint32_t>(p[1]) << 8)
        | (static_cast<uint32_t>(p[2]) << 16)
        | (static_cast<uint32_t>(p[3]) << 24);
    *skippable = (magic & ZSTD_MAGIC_SKIPPABLE_MASK) == ZSTD_MAGIC_SKIPPABLE_START;
    return magic == ZSTD_MAGICNUMBER || *skippable;
}

/** Reads the frame at p (n bytes left of the input): its full size, whether it
 *  is skippable, and the content size its header declares. Returns
 *  CIPHERBIRD_ZSTD_OK or the code that refuses it. */
int zstd_read_frame(const uint8_t* p, size_t n, ZstdFrame* f) {
    const size_t size = ZSTD_findFrameCompressedSize(p, n);
    if (ZSTD_isError(size) || size == 0 || size > n) return CIPHERBIRD_ZSTD_ERR_MALFORMED;
    f->size = size;
    if (f->skippable) return CIPHERBIRD_ZSTD_OK;
    ZSTD_FrameHeader h;
    if (ZSTD_getFrameHeader(&h, p, n) != 0 || h.frameType != ZSTD_frame) {
        return CIPHERBIRD_ZSTD_ERR_MALFORMED;
    }
    if (h.dictID != 0) return CIPHERBIRD_ZSTD_ERR_DICTIONARY;
    f->sized = h.frameContentSize != ZSTD_CONTENTSIZE_UNKNOWN;
    f->content = f->sized ? h.frameContentSize : 0;
    return CIPHERBIRD_ZSTD_OK;
}

/** The totals of a header walk over a whole input: the sizes the frames
 *  declare, and for frames that declare none, the most their blocks can hold
 *  (blocks times min(128 KiB, window)), saturated at SIZE_MAX. */
struct ZstdPlan {
    size_t declared = 0;
    size_t unsized_bound = 0;
    bool unsized = false;
};

/** Walks every frame header of src and applies the policy flags, without
 *  decoding or allocating. */
int zstd_plan(const uint8_t* src, size_t len, size_t max_output, uint32_t flags,
              ZstdPlan* plan) {
    if (len == 0) return CIPHERBIRD_ZSTD_ERR_MALFORMED;
    const bool one = (flags & CIPHERBIRD_ZSTD_ONE_FRAME) != 0;
    const bool require = (flags & CIPHERBIRD_ZSTD_REQUIRE_CONTENT_SIZE) != 0;
    size_t pos = 0;
    while (pos < len) {
        ZstdFrame f;
        if (!zstd_starts_frame(src + pos, len - pos, &f.skippable)) {
            return pos == 0 ? CIPHERBIRD_ZSTD_ERR_MALFORMED : CIPHERBIRD_ZSTD_ERR_TRAILING_DATA;
        }
        if (one && (pos != 0 || f.skippable)) return CIPHERBIRD_ZSTD_ERR_FRAME_COUNT;
        const int rc = zstd_read_frame(src + pos, len - pos, &f);
        if (rc != CIPHERBIRD_ZSTD_OK) return rc;
        if (!f.skippable && !f.sized) {
            if (require) return CIPHERBIRD_ZSTD_ERR_NO_CONTENT_SIZE;
            const unsigned long long bound = ZSTD_decompressBound(src + pos, f.size);
            if (bound == ZSTD_CONTENTSIZE_ERROR) return CIPHERBIRD_ZSTD_ERR_MALFORMED;
            const size_t room = SIZE_MAX - plan->unsized_bound;
            plan->unsized_bound = bound > room ? SIZE_MAX : plan->unsized_bound + static_cast<size_t>(bound);
            plan->unsized = true;
        }
        if (f.sized) {
            if (f.content > max_output - plan->declared) return CIPHERBIRD_ZSTD_ERR_TOO_LARGE;
            plan->declared += static_cast<size_t>(f.content);
        }
        pos += f.size;
    }
    return CIPHERBIRD_ZSTD_OK;
}

/** Maps the error of decoding one frame into dst to a return code. Running
 *  out of room is TOO_LARGE only when the room was the caller's max_output;
 *  past a declared size or the block bound it means the frame lied. */
int zstd_decode_error(size_t r, bool room_is_the_limit) {
    switch (ZSTD_getErrorCode(r)) {
    case ZSTD_error_dstSize_tooSmall:
        return room_is_the_limit ? CIPHERBIRD_ZSTD_ERR_TOO_LARGE : CIPHERBIRD_ZSTD_ERR_MALFORMED;
    case ZSTD_error_dictionary_wrong:
        return CIPHERBIRD_ZSTD_ERR_DICTIONARY;
    case ZSTD_error_memory_allocation:
        return CIPHERBIRD_ZSTD_ERR_INTERNAL;
    default:
        return CIPHERBIRD_ZSTD_ERR_MALFORMED;
    }
}

/** Decodes every zstd frame of src, already checked by zstd_plan, into dst
 *  (cap bytes, which is max_output when cap_is_limit). A sized frame gets
 *  exactly its declared size, an unsized one the room left. Writes the
 *  output length to *produced. */
int zstd_decode(ZSTD_DCtx* dctx, const uint8_t* src, size_t len,
                uint8_t* dst, size_t cap, bool cap_is_limit, size_t* produced) {
    size_t pos = 0;
    size_t at = 0;
    while (pos < len) {
        ZstdFrame f;
        zstd_starts_frame(src + pos, len - pos, &f.skippable);
        const int rc = zstd_read_frame(src + pos, len - pos, &f);
        if (rc != CIPHERBIRD_ZSTD_OK) return rc;
        if (!f.skippable) {
            const size_t room = cap - at;
            if (f.sized && f.content > room) return CIPHERBIRD_ZSTD_ERR_TOO_LARGE;
            const size_t want = f.sized ? static_cast<size_t>(f.content) : room;
            const size_t r = ZSTD_decompressDCtx(dctx, dst + at, want, src + pos, f.size);
            if (ZSTD_isError(r)) return zstd_decode_error(r, !f.sized && cap_is_limit);
            if (f.sized && r != want) return CIPHERBIRD_ZSTD_ERR_MALFORMED;
            at += r;
        }
        pos += f.size;
    }
    *produced = at;
    return CIPHERBIRD_ZSTD_OK;
}

/** Wipes and frees a malloc'd block of n bytes. */
void zstd_release(void* p, size_t n) {
    if (!p) return;
    sodium_memzero(p, n);
    std::free(p);
}

}

extern "C" {

CRYPTO_API int cipherbird_zstd_decompress(const uint8_t* src, size_t src_len,
                                          size_t max_output, uint32_t flags,
                                          CryptoBuffer* out) {
    if (!out) return CIPHERBIRD_ZSTD_ERR_ARGUMENT;
    *out = CryptoBuffer{nullptr, 0};
    if ((!src && src_len != 0) || (flags & ~kZstdKnownFlags) != 0) {
        return CIPHERBIRD_ZSTD_ERR_ARGUMENT;
    }
    ZstdPlan plan;
    int rc = zstd_plan(src, src_len, max_output, flags, &plan);
    if (rc != CIPHERBIRD_ZSTD_OK) return rc;

    size_t cap = plan.declared;
    bool cap_is_limit = false;
    if (plan.unsized) {
        const size_t room = SIZE_MAX - plan.declared;
        const size_t bound = plan.unsized_bound > room ? SIZE_MAX : plan.declared + plan.unsized_bound;
        cap_is_limit = bound >= max_output;
        cap = cap_is_limit ? max_output : bound;
    }
    auto* dst = static_cast<uint8_t*>(std::malloc(cap ? cap : 1));
    const size_t ws_size = ZSTD_estimateDCtxSize();
    void* ws = std::malloc(ws_size);
    ZSTD_DCtx* dctx = ws ? ZSTD_initStaticDCtx(ws, ws_size) : nullptr;
    size_t produced = 0;
    rc = (dst && dctx) ? zstd_decode(dctx, src, src_len, dst, cap, cap_is_limit, &produced)
                       : CIPHERBIRD_ZSTD_ERR_INTERNAL;
    zstd_release(ws, ws_size);
    if (rc != CIPHERBIRD_ZSTD_OK) {
        zstd_release(dst, cap ? cap : 1);
        return rc;
    }
    if (plan.unsized) {
        auto* exact = static_cast<uint8_t*>(std::malloc(produced ? produced : 1));
        if (exact) std::memcpy(exact, dst, produced);
        zstd_release(dst, cap ? cap : 1);
        if (!exact) return CIPHERBIRD_ZSTD_ERR_INTERNAL;
        dst = exact;
    }
    *out = CryptoBuffer{dst, produced};
    return CIPHERBIRD_ZSTD_OK;
}

}

#endif
