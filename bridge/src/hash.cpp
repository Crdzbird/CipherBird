/*
 * Hashing: BLAKE2b, SHA-2, HMAC, Argon2id, BLAKE3 and HKDF.
 */
#include "internal.hpp"

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
#include <cipherbird/hash.hpp>

extern "C" {

CRYPTO_API CryptoStatus cipherbird_blake2b(const uint8_t* msg, size_t msg_len,
                                                 const uint8_t* key, size_t key_len,
                                                 CryptoBuffer* out) try {
    CL_OUT(out);
    if (key && key_len > 0) {
        auto r = crypto::hash::Blake2b::keyed(sp(msg, msg_len), sp(key, key_len));
        return put_result(out, r);
    }
    const auto in = sp(msg, msg_len);
    CryptoBuffer buf = alloc_buf(crypto::hash::Blake2b::DIGEST_BYTES);
    if (crypto_generichash(buf.data, buf.len, in.data(), in.size(), nullptr, 0) != 0) {
        std::free(buf.data);
        return fail(CIPHERBIRD_E_INTERNAL, "Blake2b: hashing failed");
    }
    *out = buf;
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_blake2b_keyed(const uint8_t* msg, size_t msg_len,
                                                       const uint8_t* key, size_t key_len,
                                                       size_t out_len,
                                                       CryptoBuffer* out) try {
    CL_OUT(out);
    using B = crypto::hash::Blake2b;
    if (out_len < B::OUT_BYTES_MIN || out_len > B::OUT_BYTES_MAX)
        return fail(CIPHERBIRD_E_ARGUMENT, "Blake2b: invalid output length");
    if (key_len != 0 && (key_len < B::KEY_BYTES_MIN || key_len > B::KEY_BYTES_MAX))
        return fail(CIPHERBIRD_E_ARGUMENT, "Blake2b: invalid key length");
    if ((!msg && msg_len != 0) || (!key && key_len != 0))
        return fail(CIPHERBIRD_E_ARGUMENT, "Blake2b: null input");
    CryptoBuffer buf = alloc_buf(out_len);
    if (crypto_generichash(buf.data, out_len, msg_len ? msg : nullptr, msg_len,
                           key_len ? key : nullptr, key_len) != 0) {
        cipherbird_buffer_free(&buf);
        return fail(CIPHERBIRD_E_INTERNAL, "Blake2b: hashing failed");
    }
    *out = buf;
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_sha256(const uint8_t* msg, size_t msg_len, CryptoBuffer* out) try {
    CL_OUT(out);
    const auto in = sp(msg, msg_len);
    CryptoBuffer buf = alloc_buf(crypto::hash::Sha256::DIGEST_BYTES);
    if (crypto_hash_sha256(buf.data, in.data(), in.size()) != 0) {
        std::free(buf.data);
        return fail(CIPHERBIRD_E_INTERNAL, "SHA256: failed");
    }
    *out = buf;
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_sha512(const uint8_t* msg, size_t msg_len, CryptoBuffer* out) try {
    CL_OUT(out);
    const auto in = sp(msg, msg_len);
    CryptoBuffer buf = alloc_buf(crypto::hash::Sha512::DIGEST_BYTES);
    if (crypto_hash_sha512(buf.data, in.data(), in.size()) != 0) {
        std::free(buf.data);
        return fail(CIPHERBIRD_E_INTERNAL, "SHA512: failed");
    }
    *out = buf;
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_hmac_sha512(const uint8_t* msg, size_t msg_len,
                                                     const uint8_t* key, size_t key_len,
                                                     CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::hash::HmacSha512::compute(sp(msg, msg_len), sp(key, key_len));
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_hmac_sha512_verify(const uint8_t* msg, size_t msg_len,
                                             const uint8_t* mac, size_t mac_len,
                                             const uint8_t* key, size_t key_len) try {
    if (!crypto::hash::HmacSha512::verify(sp(msg, msg_len), sp(mac, mac_len), sp(key, key_len)))
        return fail(CIPHERBIRD_E_VERIFY, "HMAC-SHA512: verification failed");
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_argon2id_hash_str(const char* password,
                                                           uint64_t ops, size_t mem,
                                                           CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::hash::Argon2id::hash_password_str(password, ops, mem);
    if (r.is_err()) return fail_from(r.error().message);
    auto& s = r.value();
    CryptoBuffer buf = alloc_buf(s.size() + 1);
    buf.len = s.size();
    std::memcpy(buf.data, s.data(), buf.len);
    buf.data[buf.len] = 0;
    *out = buf;
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_argon2id_verify_str(const char* password, const char* phc_str) try {
    if (!password || !phc_str) return fail(CIPHERBIRD_E_ARGUMENT, "Argon2id: password or PHC string is NULL");
    if (!crypto::hash::Argon2id::verify_str(password, phc_str))
        return fail(CIPHERBIRD_E_VERIFY, "Argon2id: password verification failed");
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_argon2id_derive(const char* password,
                                                         const uint8_t* salt, size_t salt_len,
                                                         size_t key_len, uint64_t ops, size_t mem,
                                                         CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::hash::Argon2id::derive_key(password, sp(salt, salt_len), key_len, ops, mem);
    return put_result(out, r);
} CL_STATUS



CRYPTO_API CryptoStatus cipherbird_blake3(const uint8_t* msg, size_t msg_len,
                                                size_t out_len,
                                                CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_BLAKE3
    const auto in = sp(msg, msg_len);
    CryptoBuffer buf = alloc_buf(out_len == 0 ? 32 : out_len);
    crypto::hash::blake3_hasher h;
    crypto::hash::blake3_hasher_init(&h);
    crypto::hash::blake3_hasher_update(&h, in.data(), in.size());
    crypto::hash::blake3_hasher_finalize(&h, buf.data, buf.len);
    sodium_memzero(&h, sizeof(h));
    *out = buf;
    return succeed();
#else
    (void)msg; (void)msg_len; (void)out_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, "BLAKE3 not enabled (build with -DCIPHERBIRD_BLAKE3=ON)");
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_blake3_keyed(const uint8_t* msg, size_t msg_len,
                                                      const uint8_t* key, size_t key_len,
                                                      size_t out_len,
                                                      CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_BLAKE3
    auto r = crypto::hash::Blake3::keyed(sp(msg, msg_len), sp(key, key_len), out_len == 0 ? 32 : out_len);
    return put_result(out, r);
#else
    (void)msg; (void)msg_len; (void)key; (void)key_len; (void)out_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, "BLAKE3 not enabled");
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_blake3_derive_key(const char* context,
                                                           const uint8_t* ikm, size_t ikm_len,
                                                           size_t out_len,
                                                           CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_BLAKE3
    auto r = crypto::hash::Blake3::derive_key(context, sp(ikm, ikm_len), out_len == 0 ? 32 : out_len);
    return put_result(out, r);
#else
    (void)context; (void)ikm; (void)ikm_len; (void)out_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, "BLAKE3 not enabled");
#endif
} CL_STATUS

#ifdef CIPHERBIRD_HAS_BLAKE3
struct cipherbird_blake3_hasher_s { crypto::hash::Blake3::Stream stream; };
#endif

CRYPTO_API CryptoStatus cipherbird_blake3_hasher_create(const uint8_t* key,
                                                              size_t key_len,
                                                              CryptoBlake3Handle* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_BLAKE3
    if (key == nullptr) {
        *out = new cipherbird_blake3_hasher_s{};
        return succeed();
    }
    if (key_len != 32) return fail(CIPHERBIRD_E_ARGUMENT, "BLAKE3: key must be exactly 32 bytes");
    *out = new cipherbird_blake3_hasher_s{crypto::hash::Blake3::Stream(sp(key, key_len))};
    return succeed();
#else
    (void)key; (void)key_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, "BLAKE3 not enabled (build with -DCIPHERBIRD_BLAKE3=ON)");
#endif
} CL_STATUS



CRYPTO_API CryptoStatus cipherbird_blake3_hasher_update(CryptoBlake3Handle h,
                                               const uint8_t* data, size_t len) try {
#ifdef CIPHERBIRD_HAS_BLAKE3
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "BLAKE3: null handle");
    const auto in = sp(data, len);
    try {
        h->stream.update(in);
    } catch (const std::runtime_error& e) {
        return fail(CIPHERBIRD_E_STATE, e.what());
    }
    return succeed();
#else
    (void)h; (void)data; (void)len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, "BLAKE3 not enabled (build with -DCIPHERBIRD_BLAKE3=ON)");
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_blake3_hasher_finalize(
    CryptoBlake3Handle h, size_t out_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_BLAKE3
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "BLAKE3: null handle");
    const size_t n = out_len == 0 ? 32 : out_len;
    try {
        if (h->stream.keyed()) return put(out, h->stream.finalize(n));
        return put(out, h->stream.finalize_digest(n));
    } catch (const std::runtime_error& e) {
        return fail(CIPHERBIRD_E_STATE, e.what());
    }
#else
    (void)h; (void)out_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, "BLAKE3 not enabled (build with -DCIPHERBIRD_BLAKE3=ON)");
#endif
} CL_STATUS

CRYPTO_API void cipherbird_blake3_hasher_free(CryptoBlake3Handle h) {
#ifdef CIPHERBIRD_HAS_BLAKE3
    delete h;
#else
    (void)h;
#endif
}



CRYPTO_API CryptoStatus cipherbird_hmac_sha256(const uint8_t* msg, size_t msg_len,
                                                     const uint8_t* key, size_t key_len,
                                                     CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::hash::HmacSha256::compute(sp(msg, msg_len), sp(key, key_len));
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_hmac_sha256_verify(const uint8_t* msg, size_t msg_len,
                                             const uint8_t* mac, size_t mac_len,
                                             const uint8_t* key, size_t key_len) try {
    if (!crypto::hash::HmacSha256::verify(sp(msg, msg_len), sp(mac, mac_len), sp(key, key_len)))
        return fail(CIPHERBIRD_E_VERIFY, "HMAC-SHA256: verification failed");
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_hkdf_extract(const uint8_t* salt, size_t salt_len,
                                                      const uint8_t* ikm, size_t ikm_len,
                                                      CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::hash::HkdfSha256::extract(
        opt_sp(salt, salt_len),
        sp(ikm, ikm_len));
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_hkdf_expand(const uint8_t* prk, size_t prk_len,
                                                     const uint8_t* info, size_t info_len,
                                                     size_t out_len,
                                                     CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::hash::HkdfSha256::expand(
        sp(prk, prk_len),
        opt_sp(info, info_len),
        out_len);
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_hkdf_derive(const uint8_t* ikm, size_t ikm_len,
                                                     const uint8_t* salt, size_t salt_len,
                                                     const uint8_t* info, size_t info_len,
                                                     size_t out_len,
                                                     CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::hash::HkdfSha256::derive(
        sp(ikm, ikm_len),
        opt_sp(salt, salt_len),
        opt_sp(info, info_len),
        out_len);
    return put_result(out, r);
} CL_STATUS

}
#endif
