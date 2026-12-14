/*
 * Post-quantum: ML-KEM, the hybrid KEMs, ML-DSA, the hybrid signature
 * and SLH-DSA.
 */
#include "internal.hpp"

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
#include <cipherbird/pq.hpp>
#include <cipherbird/hybrid_sig.hpp>
#include <cipherbird/hybrid_kem.hpp>
#include <cipherbird/sntrup_x25519.hpp>

extern "C" {

CRYPTO_API void cipherbird_kem_encaps_free(CryptoKemEncapsResult* r) {
    if (!r) return;
    cipherbird_buffer_free(&r->ciphertext);
    cipherbird_buffer_free(&r->shared_secret);
}

#ifdef CIPHERBIRD_HAS_PQ
static crypto::pq::MlKem::Level to_kem_level(int l) {
    switch (l) {
        case 0: return crypto::pq::MlKem::Level::KEM_512;
        case 2: return crypto::pq::MlKem::Level::KEM_1024;
        default: return crypto::pq::MlKem::Level::KEM_768;
    }
}
static crypto::pq::MlDsa::Level to_dsa_level(int l) {
    switch (l) {
        case 0: return crypto::pq::MlDsa::Level::DSA_44;
        case 2: return crypto::pq::MlDsa::Level::DSA_87;
        default: return crypto::pq::MlDsa::Level::DSA_65;
    }
}
static crypto::pq::SlhDsa::Level to_slh_level(int l) {
    switch (l) {
        case 0: return crypto::pq::SlhDsa::Level::L128s;
        case 1: return crypto::pq::SlhDsa::Level::L128f;
        case 2: return crypto::pq::SlhDsa::Level::L192s;
        case 3: return crypto::pq::SlhDsa::Level::L192f;
        case 4: return crypto::pq::SlhDsa::Level::L256s;
        case 5: return crypto::pq::SlhDsa::Level::L256f;
        default: return crypto::pq::SlhDsa::Level::L128f;
    }
}
static crypto::pq::SlhDsa::HashFamily to_slh_hash(int h) {
    return h == 1 ? crypto::pq::SlhDsa::HashFamily::SHAKE
                  : crypto::pq::SlhDsa::HashFamily::SHA2;
}
#endif

CRYPTO_API CryptoKeyPair cipherbird_ml_kem_keygen(int level) try {
#ifdef CIPHERBIRD_HAS_PQ
    auto r = crypto::pq::MlKem::generate_keypair(to_kem_level(level));
    if (r.is_err()) return { null_buf(), null_buf() };
    return { to_cbuf(r.value().public_key), to_cbuf(r.value().secret_key) };
#else
    (void)level;
    return { null_buf(), null_buf() };
#endif
} CL_FAIL_KP

CRYPTO_API CryptoKemEncapsResult cipherbird_ml_kem_encapsulate(
    const uint8_t* public_key, size_t pk_len, int level, char** out_error) try {
#ifdef CIPHERBIRD_HAS_PQ
    auto r = crypto::pq::MlKem::encapsulate(sp(public_key, pk_len), to_kem_level(level));
    if (r.is_err()) {
        if (out_error) *out_error = dup_str(r.error().message);
        return { null_buf(), null_buf() };
    }
    if (out_error) *out_error = nullptr;
    return { to_cbuf(r.value().ciphertext), to_cbuf(r.value().shared_secret) };
#else
    (void)public_key; (void)pk_len; (void)level;
    if (out_error) *out_error = dup_str("PQ not enabled (build with -DCIPHERBIRD_PQ=ON)");
    return { null_buf(), null_buf() };
#endif
} CL_FAIL_KEM

CRYPTO_API CryptoBufferResult cipherbird_ml_kem_decapsulate(
    const uint8_t* ciphertext, size_t ct_len,
    const uint8_t* secret_key, size_t sk_len, int level) try {
#ifdef CIPHERBIRD_HAS_PQ
    auto r = crypto::pq::MlKem::decapsulate(sp(ciphertext, ct_len), sp(secret_key, sk_len), to_kem_level(level));
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
#else
    (void)ciphertext; (void)ct_len; (void)secret_key; (void)sk_len; (void)level;
    return err_buf("PQ not enabled");
#endif
} CL_FAIL_BUFRES

CRYPTO_API CryptoKeyPair cipherbird_hybrid_kem_keygen(void) try {
#if defined(CIPHERBIRD_HAS_PQ) && defined(CIPHERBIRD_HAS_NATIVE_COMBINERS)
    auto r = crypto::pq::HybridKem::generate_keypair();
    if (r.is_err()) return { null_buf(), null_buf() };
    return { to_cbuf(r.value().public_key), to_cbuf(r.value().secret_key) };
#else
    return { null_buf(), null_buf() };
#endif
} CL_FAIL_KP

CRYPTO_API CryptoKemEncapsResult cipherbird_hybrid_kem_encapsulate(
    const uint8_t* public_key, size_t pk_len, char** out_error) try {
#if defined(CIPHERBIRD_HAS_PQ) && defined(CIPHERBIRD_HAS_NATIVE_COMBINERS)
    auto r = crypto::pq::HybridKem::encapsulate(sp(public_key, pk_len));
    if (r.is_err()) {
        if (out_error) *out_error = dup_str(r.error().message);
        return { null_buf(), null_buf() };
    }
    if (out_error) *out_error = nullptr;
    return { to_cbuf(r.value().ciphertext), to_cbuf(r.value().shared_secret) };
#else
    (void)public_key; (void)pk_len;
    if (out_error) *out_error = dup_str("PQ not enabled (build with -DCIPHERBIRD_PQ=ON)");
    return { null_buf(), null_buf() };
#endif
} CL_FAIL_KEM

CRYPTO_API CryptoBufferResult cipherbird_hybrid_kem_decapsulate(
    const uint8_t* ciphertext, size_t ct_len,
    const uint8_t* secret_key, size_t sk_len) try {
#if defined(CIPHERBIRD_HAS_PQ) && defined(CIPHERBIRD_HAS_NATIVE_COMBINERS)
    auto r = crypto::pq::HybridKem::decapsulate(sp(ciphertext, ct_len), sp(secret_key, sk_len));
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
#else
    (void)ciphertext; (void)ct_len; (void)secret_key; (void)sk_len;
    return err_buf("PQ not enabled");
#endif
} CL_FAIL_BUFRES

// ── Hybrid KEM (X25519 + sntrup761) ─────────────────────────────────────────
#ifdef CIPHERBIRD_HAS_NATIVE_COMBINERS
CRYPTO_API CryptoKeyPair cipherbird_sntrup_x25519_keygen(void) try {
#ifdef CIPHERBIRD_HAS_PQ
    auto r = crypto::pq::SntrupX25519::generate_keypair();
    if (r.is_err()) return { null_buf(), null_buf() };
    return { to_cbuf(r.value().public_key), to_cbuf(r.value().secret_key) };
#else
    return { null_buf(), null_buf() };
#endif
} CL_FAIL_KP
#endif

#ifdef CIPHERBIRD_HAS_NATIVE_COMBINERS
CRYPTO_API CryptoKemEncapsResult cipherbird_sntrup_x25519_encapsulate(
    const uint8_t* public_key, size_t pk_len, char** out_error) try {
#ifdef CIPHERBIRD_HAS_PQ
    auto r = crypto::pq::SntrupX25519::encapsulate(sp(public_key, pk_len));
    if (r.is_err()) {
        if (out_error) *out_error = dup_str(r.error().message);
        return { null_buf(), null_buf() };
    }
    if (out_error) *out_error = nullptr;
    return { to_cbuf(r.value().ciphertext), to_cbuf(r.value().shared_secret) };
#else
    (void)public_key; (void)pk_len;
    if (out_error) *out_error = dup_str("PQ not enabled (build with -DCIPHERBIRD_PQ=ON)");
    return { null_buf(), null_buf() };
#endif
} CL_FAIL_KEM
#endif

#ifdef CIPHERBIRD_HAS_NATIVE_COMBINERS
CRYPTO_API CryptoBufferResult cipherbird_sntrup_x25519_decapsulate(
    const uint8_t* ciphertext, size_t ct_len,
    const uint8_t* secret_key, size_t sk_len) try {
#ifdef CIPHERBIRD_HAS_PQ
    auto r = crypto::pq::SntrupX25519::decapsulate(sp(ciphertext, ct_len), sp(secret_key, sk_len));
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
#else
    (void)ciphertext; (void)ct_len; (void)secret_key; (void)sk_len;
    return err_buf("PQ not enabled");
#endif
} CL_FAIL_BUFRES
#endif



CRYPTO_API CryptoKeyPair cipherbird_ml_dsa_keygen(int level) try {
#ifdef CIPHERBIRD_HAS_PQ
    auto r = crypto::pq::MlDsa::generate_keypair(to_dsa_level(level));
    if (r.is_err()) return { null_buf(), null_buf() };
    return { to_cbuf(r.value().public_key), to_cbuf(r.value().secret_key) };
#else
    (void)level;
    return { null_buf(), null_buf() };
#endif
} CL_FAIL_KP

CRYPTO_API CryptoBufferResult cipherbird_ml_dsa_sign(
    const uint8_t* msg, size_t msg_len,
    const uint8_t* secret_key, size_t sk_len, int level) try {
#ifdef CIPHERBIRD_HAS_PQ
    auto r = crypto::pq::MlDsa::sign(sp(msg, msg_len), sp(secret_key, sk_len), to_dsa_level(level));
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
#else
    (void)msg; (void)msg_len; (void)secret_key; (void)sk_len; (void)level;
    return err_buf("PQ not enabled");
#endif
} CL_FAIL_BUFRES

CRYPTO_API int cipherbird_ml_dsa_verify(
    const uint8_t* msg, size_t msg_len,
    const uint8_t* sig, size_t sig_len,
    const uint8_t* public_key, size_t pk_len, int level) try {
#ifdef CIPHERBIRD_HAS_PQ
    auto r = crypto::pq::MlDsa::verify(sp(msg, msg_len), sp(sig, sig_len), sp(public_key, pk_len), to_dsa_level(level));
    return r.is_ok() ? 1 : 0;
#else
    (void)msg; (void)msg_len; (void)sig; (void)sig_len; (void)public_key; (void)pk_len; (void)level;
    return 0;
#endif
} CL_FAIL_INT

CRYPTO_API CryptoKeyPair cipherbird_hybrid_sig_keygen(void) try {
#ifdef CIPHERBIRD_HAS_PQ
    auto r = crypto::pq::HybridSig::generate_keypair();
    if (r.is_err()) return { null_buf(), null_buf() };
    return { to_cbuf(r.value().public_key), to_cbuf(r.value().secret_key) };
#else
    return { null_buf(), null_buf() };
#endif
} CL_FAIL_KP

CRYPTO_API CryptoBufferResult cipherbird_hybrid_sig_sign(
    const uint8_t* msg, size_t msg_len,
    const uint8_t* secret_key, size_t sk_len) try {
#ifdef CIPHERBIRD_HAS_PQ
    auto r = crypto::pq::HybridSig::sign(sp(msg, msg_len), sp(secret_key, sk_len));
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
#else
    (void)msg; (void)msg_len; (void)secret_key; (void)sk_len;
    return err_buf("PQ not enabled");
#endif
} CL_FAIL_BUFRES

CRYPTO_API int cipherbird_hybrid_sig_verify(
    const uint8_t* msg, size_t msg_len,
    const uint8_t* sig, size_t sig_len,
    const uint8_t* public_key, size_t pk_len) try {
#ifdef CIPHERBIRD_HAS_PQ
    auto r = crypto::pq::HybridSig::verify(sp(msg, msg_len), sp(sig, sig_len), sp(public_key, pk_len));
    return r.is_ok() ? 1 : 0;
#else
    (void)msg; (void)msg_len; (void)sig; (void)sig_len; (void)public_key; (void)pk_len;
    return 0;
#endif
} CL_FAIL_INT

CRYPTO_API CryptoKeyPair cipherbird_slh_dsa_keygen(int level, int hash_family) try {
#ifdef CIPHERBIRD_HAS_PQ
    auto r = crypto::pq::SlhDsa::generate_keypair(to_slh_level(level), to_slh_hash(hash_family));
    if (r.is_err()) return { null_buf(), null_buf() };
    return { to_cbuf(r.value().public_key), to_cbuf(r.value().secret_key) };
#else
    (void)level; (void)hash_family;
    return { null_buf(), null_buf() };
#endif
} CL_FAIL_KP

CRYPTO_API CryptoBufferResult cipherbird_slh_dsa_sign(
    const uint8_t* msg, size_t msg_len,
    const uint8_t* secret_key, size_t sk_len, int level, int hash_family) try {
#ifdef CIPHERBIRD_HAS_PQ
    auto r = crypto::pq::SlhDsa::sign(sp(msg, msg_len), sp(secret_key, sk_len), to_slh_level(level), to_slh_hash(hash_family));
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
#else
    (void)msg; (void)msg_len; (void)secret_key; (void)sk_len; (void)level; (void)hash_family;
    return err_buf("PQ not enabled");
#endif
} CL_FAIL_BUFRES

CRYPTO_API int cipherbird_slh_dsa_verify(
    const uint8_t* msg, size_t msg_len,
    const uint8_t* sig, size_t sig_len,
    const uint8_t* public_key, size_t pk_len, int level, int hash_family) try {
#ifdef CIPHERBIRD_HAS_PQ
    auto r = crypto::pq::SlhDsa::verify(sp(msg, msg_len), sp(sig, sig_len), sp(public_key, pk_len), to_slh_level(level), to_slh_hash(hash_family));
    return r.is_ok() ? 1 : 0;
#else
    (void)msg; (void)msg_len; (void)sig; (void)sig_len; (void)public_key; (void)pk_len; (void)level; (void)hash_family;
    return 0;
#endif
} CL_FAIL_INT

}
#endif
