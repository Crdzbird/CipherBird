/**
 * cipherbird_zstd_decompress: the official zstd decoder (third_party/zstd,
 * zstd 1.6.0's single-file decompressor) behind an output bound and a
 * frame-by-frame policy check.
 *
 * A translation unit of its own, so zstd's macros reach no other part of the
 * bridge. It compiles as C++, as every engine build compiles the bridge with
 * a C++ driver (em++ and g++ would compile a .c file as C++ too); zstd_names.h
 * gives zstd's C symbols a cbzstd_ prefix, so a static engine defines no
 * symbol that a separately linked zstd also defines.
 */
#include "internal.hpp"

#include "../../third_party/zstd/zstd_names.h"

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
#include "../../third_party/zstd/zstddeclib.c"
#if defined(__clang__)
#  pragma clang diagnostic pop
#elif defined(__GNUC__)
#  pragma GCC diagnostic pop
#endif

namespace {

/** The statuses of a refused input, with the message that names the case. */
CryptoStatus zstd_malformed() noexcept { return fail(CIPHERBIRD_E_FORMAT, "zstd: malformed frame"); }
CryptoStatus zstd_too_large() noexcept { return fail(CIPHERBIRD_E_LIMIT, "zstd: output exceeds max_output"); }
CryptoStatus zstd_dictionary() noexcept {
    return fail(CIPHERBIRD_E_UNAVAILABLE, "zstd: frame needs a dictionary; none is supported");
}
CryptoStatus zstd_nomem() noexcept { return fail(CIPHERBIRD_E_NOMEM, "out of memory"); }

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
 *  CIPHERBIRD_OK or the status that refuses it. */
CryptoStatus zstd_read_frame(const uint8_t* p, size_t n, ZstdFrame* f) {
    const size_t size = ZSTD_findFrameCompressedSize(p, n);
    if (ZSTD_isError(size) || size == 0 || size > n) return zstd_malformed();
    f->size = size;
    if (f->skippable) return CIPHERBIRD_OK;
    ZSTD_FrameHeader h;
    if (ZSTD_getFrameHeader(&h, p, n) != 0 || h.frameType != ZSTD_frame) {
        return zstd_malformed();
    }
    if (h.dictID != 0) return zstd_dictionary();
    f->sized = h.frameContentSize != ZSTD_CONTENTSIZE_UNKNOWN;
    f->content = f->sized ? h.frameContentSize : 0;
    return CIPHERBIRD_OK;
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
CryptoStatus zstd_plan(const uint8_t* src, size_t len, size_t max_output, uint32_t flags,
              ZstdPlan* plan) {
    if (len == 0) return zstd_malformed();
    const bool one = (flags & CIPHERBIRD_ZSTD_ONE_FRAME) != 0;
    const bool require = (flags & CIPHERBIRD_ZSTD_REQUIRE_CONTENT_SIZE) != 0;
    size_t pos = 0;
    while (pos < len) {
        ZstdFrame f;
        if (!zstd_starts_frame(src + pos, len - pos, &f.skippable)) {
            if (pos == 0) return zstd_malformed();
            return fail(CIPHERBIRD_E_FORMAT, "zstd: data follows the last frame");
        }
        if (one && (pos != 0 || f.skippable)) {
            return fail(CIPHERBIRD_E_FORMAT, "zstd: input is not exactly one zstd frame");
        }
        const CryptoStatus rc = zstd_read_frame(src + pos, len - pos, &f);
        if (rc != CIPHERBIRD_OK) return rc;
        if (!f.skippable && !f.sized) {
            if (require) return fail(CIPHERBIRD_E_FORMAT, "zstd: a frame declares no content size");
            const unsigned long long bound = ZSTD_decompressBound(src + pos, f.size);
            if (bound == ZSTD_CONTENTSIZE_ERROR) return zstd_malformed();
            const size_t room = SIZE_MAX - plan->unsized_bound;
            plan->unsized_bound = bound > room ? SIZE_MAX : plan->unsized_bound + static_cast<size_t>(bound);
            plan->unsized = true;
        }
        if (f.sized) {
            if (f.content > max_output - plan->declared) return zstd_too_large();
            plan->declared += static_cast<size_t>(f.content);
        }
        pos += f.size;
    }
    return CIPHERBIRD_OK;
}

/** Maps the error of decoding one frame into dst to a status. Running out
 *  of room is CIPHERBIRD_E_LIMIT only when the room was the caller's
 *  max_output; past a declared size or the block bound it means the frame
 *  lied, which is CIPHERBIRD_E_FORMAT. */
CryptoStatus zstd_decode_error(size_t r, bool room_is_the_limit) {
    switch (ZSTD_getErrorCode(r)) {
    case ZSTD_error_dstSize_tooSmall:
        return room_is_the_limit ? zstd_too_large() : zstd_malformed();
    case ZSTD_error_dictionary_wrong:
        return zstd_dictionary();
    case ZSTD_error_memory_allocation:
        return zstd_nomem();
    default:
        return zstd_malformed();
    }
}

/** Decodes every zstd frame of src, already checked by zstd_plan, into dst
 *  (cap bytes, which is max_output when cap_is_limit). A sized frame gets
 *  exactly its declared size, an unsized one the room left. Writes the
 *  output length to *produced. */
CryptoStatus zstd_decode(ZSTD_DCtx* dctx, const uint8_t* src, size_t len,
                uint8_t* dst, size_t cap, bool cap_is_limit, size_t* produced) {
    size_t pos = 0;
    size_t at = 0;
    while (pos < len) {
        ZstdFrame f;
        zstd_starts_frame(src + pos, len - pos, &f.skippable);
        const CryptoStatus rc = zstd_read_frame(src + pos, len - pos, &f);
        if (rc != CIPHERBIRD_OK) return rc;
        if (!f.skippable) {
            const size_t room = cap - at;
            if (f.sized && f.content > room) return zstd_too_large();
            const size_t want = f.sized ? static_cast<size_t>(f.content) : room;
            const size_t r = ZSTD_decompressDCtx(dctx, dst + at, want, src + pos, f.size);
            if (ZSTD_isError(r)) return zstd_decode_error(r, !f.sized && cap_is_limit);
            if (f.sized && r != want) return zstd_malformed();
            at += r;
        }
        pos += f.size;
    }
    *produced = at;
    return CIPHERBIRD_OK;
}

/** Wipes and frees a malloc'd block of n bytes. */
void zstd_release(void* p, size_t n) {
    if (!p) return;
    sodium_memzero(p, n);
    std::free(p);
}

}

extern "C" {

CRYPTO_API CryptoStatus cipherbird_zstd_decompress(const uint8_t* src, size_t src_len,
                                          size_t max_output, uint32_t flags,
                                          CryptoBuffer* out) {
    CL_OUT(out);
    if (!src && src_len != 0) return fail(CIPHERBIRD_E_ARGUMENT, "invalid argument: src is NULL");
    if ((flags & ~kZstdKnownFlags) != 0) return fail(CIPHERBIRD_E_ARGUMENT, "zstd: unknown flags");
    ZstdPlan plan;
    CryptoStatus rc = zstd_plan(src, src_len, max_output, flags, &plan);
    if (rc != CIPHERBIRD_OK) return rc;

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
                       : zstd_nomem();
    zstd_release(ws, ws_size);
    if (rc != CIPHERBIRD_OK) {
        zstd_release(dst, cap ? cap : 1);
        return rc;
    }
    if (plan.unsized) {
        auto* exact = static_cast<uint8_t*>(std::malloc(produced ? produced : 1));
        if (exact) std::memcpy(exact, dst, produced);
        zstd_release(dst, cap ? cap : 1);
        if (!exact) return zstd_nomem();
        dst = exact;
    }
    *out = CryptoBuffer{dst, produced};
    return succeed();
}

}
