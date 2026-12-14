/*
 * Hashing: BLAKE2b, SHA-2, HMAC, Argon2id, BLAKE3 and HKDF.
 */
#include "internal.hpp"

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
#include <cipherbird/hash.hpp>

extern "C" {

CRYPTO_API CryptoBufferResult cipherbird_blake2b(const uint8_t* msg, size_t msg_len,
                                                 const uint8_t* key, size_t key_len) try {
    if (key && key_len > 0) {
        auto r = crypto::hash::Blake2b::keyed(sp(msg, msg_len), sp(key, key_len));
        if (r.is_err()) return err_buf(r.error().message);
        return ok_buf(r.value());
    }
    const auto in = sp(msg, msg_len);
    auto out = digest_buf(crypto::hash::Blake2b::DIGEST_BYTES);
    if (out.error) return out;
    if (crypto_generichash(out.buf.data, out.buf.len, in.data(), in.size(), nullptr, 0) != 0) {
        std::free(out.buf.data);
        return err_buf("Blake2b: hashing failed");
    }
    return out;
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_blake2b_keyed(const uint8_t* msg, size_t msg_len,
                                                       const uint8_t* key, size_t key_len,
                                                       size_t out_len) try {
    using B = crypto::hash::Blake2b;
    if (out_len < B::OUT_BYTES_MIN || out_len > B::OUT_BYTES_MAX)
        return err_buf("Blake2b: invalid output length");
    if (key_len != 0 && (key_len < B::KEY_BYTES_MIN || key_len > B::KEY_BYTES_MAX))
        return err_buf("Blake2b: invalid key length");
    if ((!msg && msg_len != 0) || (!key && key_len != 0))
        return err_buf("Blake2b: null input");
    auto out = digest_buf(out_len);
    if (out.error) return out;
    if (crypto_generichash(out.buf.data, out_len, msg_len ? msg : nullptr, msg_len,
                           key_len ? key : nullptr, key_len) != 0) {
        cipherbird_buffer_free(&out.buf);
        return err_buf("Blake2b: hashing failed");
    }
    return out;
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_sha256(const uint8_t* msg, size_t msg_len) try {
    const auto in = sp(msg, msg_len);
    auto out = digest_buf(crypto::hash::Sha256::DIGEST_BYTES);
    if (out.error) return out;
    if (crypto_hash_sha256(out.buf.data, in.data(), in.size()) != 0) {
        std::free(out.buf.data);
        return err_buf("SHA256: failed");
    }
    return out;
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_sha512(const uint8_t* msg, size_t msg_len) try {
    const auto in = sp(msg, msg_len);
    auto out = digest_buf(crypto::hash::Sha512::DIGEST_BYTES);
    if (out.error) return out;
    if (crypto_hash_sha512(out.buf.data, in.data(), in.size()) != 0) {
        std::free(out.buf.data);
        return err_buf("SHA512: failed");
    }
    return out;
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_hmac_sha512(const uint8_t* msg, size_t msg_len,
                                                     const uint8_t* key, size_t key_len) try {
    auto r = crypto::hash::HmacSha512::compute(sp(msg, msg_len), sp(key, key_len));
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
} CL_FAIL_BUFRES

CRYPTO_API int cipherbird_hmac_sha512_verify(const uint8_t* msg, size_t msg_len,
                                             const uint8_t* mac, size_t mac_len,
                                             const uint8_t* key, size_t key_len) try {
    return crypto::hash::HmacSha512::verify(sp(msg, msg_len), sp(mac, mac_len), sp(key, key_len)) ? 1 : 0;
} CL_FAIL_INT

CRYPTO_API CryptoBufferResult cipherbird_argon2id_hash_str(const char* password,
                                                           uint64_t ops, size_t mem) try {
    auto r = crypto::hash::Argon2id::hash_password_str(password, ops, mem);
    if (r.is_err()) return err_buf(r.error().message);
    auto& s = r.value();
    CryptoBuffer buf;
    buf.len = s.size();
    buf.data = static_cast<uint8_t*>(std::malloc(buf.len + 1));
    if (!buf.data) { buf.len = 0; return { buf, dup_err_cstr("internal error") }; }
    std::memcpy(buf.data, s.data(), buf.len);
    buf.data[buf.len] = 0; // null terminate
    return { buf, nullptr };
} CL_FAIL_BUFRES

CRYPTO_API int cipherbird_argon2id_verify_str(const char* password, const char* phc_str) try {
    return crypto::hash::Argon2id::verify_str(password, phc_str) ? 1 : 0;
} CL_FAIL_INT

CRYPTO_API CryptoBufferResult cipherbird_argon2id_derive(const char* password,
                                                         const uint8_t* salt, size_t salt_len,
                                                         size_t key_len, uint64_t ops, size_t mem) try {
    auto r = crypto::hash::Argon2id::derive_key(password, sp(salt, salt_len), key_len, ops, mem);
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
} CL_FAIL_BUFRES



CRYPTO_API CryptoBufferResult cipherbird_blake3(const uint8_t* msg, size_t msg_len,
                                                size_t out_len) try {
#ifdef CIPHERBIRD_HAS_BLAKE3
    const auto in = sp(msg, msg_len);
    auto out = digest_buf(out_len == 0 ? 32 : out_len);
    if (out.error) return out;
    crypto::hash::blake3_hasher h;
    crypto::hash::blake3_hasher_init(&h);
    crypto::hash::blake3_hasher_update(&h, in.data(), in.size());
    crypto::hash::blake3_hasher_finalize(&h, out.buf.data, out.buf.len);
    sodium_memzero(&h, sizeof(h));
    return out;
#else
    (void)msg; (void)msg_len; (void)out_len;
    return err_buf("BLAKE3 not enabled (build with -DCIPHERBIRD_BLAKE3=ON)");
#endif
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_blake3_keyed(const uint8_t* msg, size_t msg_len,
                                                      const uint8_t* key, size_t key_len,
                                                      size_t out_len) try {
#ifdef CIPHERBIRD_HAS_BLAKE3
    auto r = crypto::hash::Blake3::keyed(sp(msg, msg_len), sp(key, key_len), out_len == 0 ? 32 : out_len);
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
#else
    (void)msg; (void)msg_len; (void)key; (void)key_len; (void)out_len;
    return err_buf("BLAKE3 not enabled");
#endif
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_blake3_derive_key(const char* context,
                                                           const uint8_t* ikm, size_t ikm_len,
                                                           size_t out_len) try {
#ifdef CIPHERBIRD_HAS_BLAKE3
    auto r = crypto::hash::Blake3::derive_key(context, sp(ikm, ikm_len), out_len == 0 ? 32 : out_len);
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
#else
    (void)context; (void)ikm; (void)ikm_len; (void)out_len;
    return err_buf("BLAKE3 not enabled");
#endif
} CL_FAIL_BUFRES

#ifdef CIPHERBIRD_HAS_BLAKE3
namespace { struct Blake3StreamImpl { crypto::hash::Blake3::Stream stream; }; }
#endif

CRYPTO_API CryptoBlake3Handle cipherbird_blake3_hasher_create(const uint8_t* key,
                                                              size_t key_len) try {
#ifdef CIPHERBIRD_HAS_BLAKE3
    if (key == nullptr)
        return static_cast<CryptoBlake3Handle>(new Blake3StreamImpl{});
    if (key_len != 32) return nullptr;
    return static_cast<CryptoBlake3Handle>(
        new Blake3StreamImpl{crypto::hash::Blake3::Stream(sp(key, key_len))});
#else
    (void)key; (void)key_len;
    return nullptr;
#endif
} CL_FAIL_PTR



CRYPTO_API int cipherbird_blake3_hasher_update(CryptoBlake3Handle h,
                                               const uint8_t* data, size_t len) try {
#ifdef CIPHERBIRD_HAS_BLAKE3
    if (!h) return 0;
    static_cast<Blake3StreamImpl*>(h)->stream.update(sp(data, len));
    return 1;
#else
    (void)h; (void)data; (void)len;
    return 0;
#endif
} CL_FAIL_INT

CRYPTO_API CryptoBufferResult cipherbird_blake3_hasher_finalize(
    CryptoBlake3Handle h, size_t out_len) try {
#ifdef CIPHERBIRD_HAS_BLAKE3
    if (!h) return err_buf("null handle");
    auto* impl = static_cast<Blake3StreamImpl*>(h);
    const size_t n = out_len == 0 ? 32 : out_len;
    if (impl->stream.keyed()) return ok_buf(impl->stream.finalize(n));
    return ok_buf(impl->stream.finalize_digest(n));
#else
    (void)h; (void)out_len;
    return err_buf("BLAKE3 not enabled (build with -DCIPHERBIRD_BLAKE3=ON)");
#endif
} CL_FAIL_BUFRES

CRYPTO_API void cipherbird_blake3_hasher_free(CryptoBlake3Handle h) {
#ifdef CIPHERBIRD_HAS_BLAKE3
    delete static_cast<Blake3StreamImpl*>(h);
#else
    (void)h;
#endif
}



CRYPTO_API CryptoBufferResult cipherbird_hmac_sha256(const uint8_t* msg, size_t msg_len,
                                                     const uint8_t* key, size_t key_len) try {
    auto r = crypto::hash::HmacSha256::compute(sp(msg, msg_len), sp(key, key_len));
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
} CL_FAIL_BUFRES

CRYPTO_API int cipherbird_hmac_sha256_verify(const uint8_t* msg, size_t msg_len,
                                             const uint8_t* mac, size_t mac_len,
                                             const uint8_t* key, size_t key_len) try {
    return crypto::hash::HmacSha256::verify(sp(msg, msg_len), sp(mac, mac_len), sp(key, key_len)) ? 1 : 0;
} CL_FAIL_INT

CRYPTO_API CryptoBufferResult cipherbird_hkdf_extract(const uint8_t* salt, size_t salt_len,
                                                      const uint8_t* ikm, size_t ikm_len) try {
    auto r = crypto::hash::HkdfSha256::extract(
        salt ? sp(salt, salt_len) : std::span<const uint8_t>{},
        sp(ikm, ikm_len));
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_hkdf_expand(const uint8_t* prk, size_t prk_len,
                                                     const uint8_t* info, size_t info_len,
                                                     size_t out_len) try {
    auto r = crypto::hash::HkdfSha256::expand(
        sp(prk, prk_len),
        info ? sp(info, info_len) : std::span<const uint8_t>{},
        out_len);
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_hkdf_derive(const uint8_t* ikm, size_t ikm_len,
                                                     const uint8_t* salt, size_t salt_len,
                                                     const uint8_t* info, size_t info_len,
                                                     size_t out_len) try {
    auto r = crypto::hash::HkdfSha256::derive(
        sp(ikm, ikm_len),
        salt ? sp(salt, salt_len) : std::span<const uint8_t>{},
        info ? sp(info, info_len) : std::span<const uint8_t>{},
        out_len);
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
} CL_FAIL_BUFRES

}
#endif
