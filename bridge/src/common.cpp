/*
 * Memory management, initialisation, random bytes, constant-time
 * comparison and the version string.
 */
#include "internal.hpp"
#include <cipherbird/cipherbird.hpp>

extern "C" {

CRYPTO_API void cipherbird_buffer_free(CryptoBuffer* buf) {
    if (!buf || !buf->data) return;
    sodium_memzero(buf->data, buf->len);
    std::free(buf->data);
    buf->data = nullptr;
    buf->len = 0;
}

CRYPTO_API void cipherbird_str_free(char* str) {
    std::free(str);
}

CRYPTO_API void cipherbird_keypair_free(CryptoKeyPair* kp) {
    if (!kp) return;
    cipherbird_buffer_free(&kp->public_key);
    cipherbird_buffer_free(&kp->secret_key);
}

CRYPTO_API void cipherbird_bundle_free(CryptoAsymBundle* b) {
    if (!b) return;
    cipherbird_buffer_free(&b->box_public);
    cipherbird_buffer_free(&b->box_secret);
    cipherbird_buffer_free(&b->sign_public);
    cipherbird_buffer_free(&b->sign_secret);
}

CRYPTO_API void cipherbird_packet_free(CryptoPacket* p) {
    if (!p) return;
    cipherbird_buffer_free(&p->ciphertext);
    cipherbird_buffer_free(&p->signature);
    cipherbird_buffer_free(&p->kdf_salt);
}

CRYPTO_API void cipherbird_derived_keys_free(CryptoDerivedKeys* dk) {
    if (!dk) return;
    cipherbird_buffer_free(&dk->symmetric_key);
    cipherbird_buffer_free(&dk->vault_master_key);
    cipherbird_buffer_free(&dk->signing_seed);
    cipherbird_buffer_free(&dk->box_seed);
    cipherbird_buffer_free(&dk->stream_key);
    cipherbird_buffer_free(&dk->raw_entropy);
}

CRYPTO_API void cipherbird_entropy_info_free(CryptoEntropyInfo* info) {
    if (!info) return;
    std::free(info->path);
    info->path = nullptr;
}


#ifdef __EMSCRIPTEN__
#include <emscripten/em_js.h>

/* Under Emscripten libsodium's default source is /dev/urandom on the in-memory
 * filesystem, which the runtime serves one byte per JavaScript call (about
 * 1.2 us per byte). This provider fills the whole buffer with the platform
 * CSPRNG in one crossing per 64 KiB, the limit crypto.getRandomValues
 * accepts. It adds no user-space generator: every byte still comes from the
 * browser's CSPRNG. */
EM_JS(void, cipherbird_fill_random, (uint8_t* ptr, size_t len), {
    var view = HEAPU8.subarray(ptr, ptr + len);
    for (var off = 0; off < len; off += 65536) {
        crypto.getRandomValues(view.subarray(off, Math.min(off + 65536, len)));
    }
});

namespace {
const char* wasm_random_name(void) { return "cipherbird_getrandomvalues"; }
void wasm_random_buf(void* const buf, const size_t size) {
    if (size > 0) cipherbird_fill_random(static_cast<uint8_t*>(buf), size);
}
uint32_t wasm_random(void) {
    uint32_t value = 0;
    wasm_random_buf(&value, sizeof value);
    return value;
}
const randombytes_implementation wasm_random_impl = {
    wasm_random_name, wasm_random, nullptr, nullptr, wasm_random_buf, nullptr
};
}
#endif

#ifdef CIPHERBIRD_TESTING
/* Test builds may substitute the initialisation step to exercise the failure
 * path; production builds do not compile this symbol. */
void (*cipherbird_testing_init_override)(void) = nullptr;
#endif

/* Returns 0 on success and -1 on any failure. This function must not share
 * the generic int fallback, whose 0 would read as success here. */
CRYPTO_API int cipherbird_init(void) {
    try {
#ifdef __EMSCRIPTEN__
        if (randombytes_set_implementation(&wasm_random_impl) != 0) return -1;
#endif
#ifdef CIPHERBIRD_TESTING
        if (cipherbird_testing_init_override) {
            cipherbird_testing_init_override();
            return 0;
        }
#endif
        crypto::init();
        return 0;
    } catch (...) {
        return -1;
    }
}

CRYPTO_API CryptoBufferResult cipherbird_random_bytes(size_t n) try {
#ifdef CIPHERBIRD_PROFILE_FIPS
    auto r = crypto::fips::Random::bytes(n);
    return r.is_err() ? err_buf(r.error().message) : ok_buf(r.value());
#else
    return ok_buf(crypto::random_bytes(n));
#endif
} CL_FAIL_BUFRES

CRYPTO_API int cipherbird_secure_equal(const uint8_t* a, size_t a_len,
                                       const uint8_t* b, size_t b_len) try {
    return crypto::secure_equal(sp(a, a_len), sp(b, b_len)) ? 1 : 0;
} CL_FAIL_INT



CRYPTO_API const char* cipherbird_version(void) {
    return "3.0.0";
}

}
