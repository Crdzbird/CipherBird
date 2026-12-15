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

#ifdef CIPHERBIRD_HAS_PQ
namespace {
using crypto::pq::MlDsa;
using crypto::pq::MlKem;
using crypto::pq::SlhDsa;

constexpr MlKem::Level kKemLevels[] = {
    MlKem::Level::KEM_512, MlKem::Level::KEM_768, MlKem::Level::KEM_1024 };
constexpr MlDsa::Level kDsaLevels[] = {
    MlDsa::Level::DSA_44, MlDsa::Level::DSA_65, MlDsa::Level::DSA_87 };
constexpr SlhDsa::Level kSlhLevels[] = {
    SlhDsa::Level::L128s, SlhDsa::Level::L128f, SlhDsa::Level::L192s,
    SlhDsa::Level::L192f, SlhDsa::Level::L256s, SlhDsa::Level::L256f };
static_assert(CIPHERBIRD_ML_KEM_1024 + 1 == std::size(kKemLevels));
static_assert(CIPHERBIRD_ML_DSA_87 + 1 == std::size(kDsaLevels));
static_assert(CIPHERBIRD_SLH_DSA_256F + 1 == std::size(kSlhLevels));

template <class T, std::size_t N>
T pick(const T (&table)[N], int selector, int fallback) {
    const bool known = selector >= 0 && static_cast<std::size_t>(selector) < N;
    return table[known ? selector : fallback];
}

MlKem::Level to_kem_level(int l) { return pick(kKemLevels, l, CIPHERBIRD_ML_KEM_768); }
MlDsa::Level to_dsa_level(int l) { return pick(kDsaLevels, l, CIPHERBIRD_ML_DSA_65); }
SlhDsa::Level to_slh_level(int l) { return pick(kSlhLevels, l, CIPHERBIRD_SLH_DSA_128F); }
SlhDsa::HashFamily to_slh_hash(int h) {
    return h == CIPHERBIRD_SLH_DSA_SHAKE ? SlhDsa::HashFamily::SHAKE : SlhDsa::HashFamily::SHA2;
}
}
#endif

extern "C" {

CRYPTO_API void cipherbird_kem_encaps_free(CryptoKemEncapsResult* r) {
    if (!r) return;
    cipherbird_buffer_free(&r->ciphertext);
    cipherbird_buffer_free(&r->shared_secret);
}


CRYPTO_API CryptoStatus cipherbird_ml_kem_keygen(int level, CryptoKeyPair* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_PQ
    auto r = crypto::pq::MlKem::generate_keypair(to_kem_level(level));
    return put_keypair(out, r);
#else
    (void)level;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_ml_kem_encapsulate(
    const uint8_t* public_key, size_t pk_len, int level,
    CryptoKemEncapsResult* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_PQ
    auto r = crypto::pq::MlKem::encapsulate(sp(public_key, pk_len), to_kem_level(level));
    return put_encaps(out, r);
#else
    (void)public_key; (void)pk_len; (void)level;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_ml_kem_decapsulate(
    const uint8_t* ciphertext, size_t ct_len,
    const uint8_t* secret_key, size_t sk_len, int level,
    CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_PQ
    auto r = crypto::pq::MlKem::decapsulate(sp(ciphertext, ct_len), sp(secret_key, sk_len), to_kem_level(level));
    return put_result(out, r);
#else
    (void)ciphertext; (void)ct_len; (void)secret_key; (void)sk_len; (void)level;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_hybrid_kem_keygen(CryptoKeyPair* out) try {
    CL_OUT(out);
#if defined(CIPHERBIRD_HAS_PQ) && defined(CIPHERBIRD_HAS_NATIVE_COMBINERS)
    auto r = crypto::pq::HybridKem::generate_keypair();
    return put_keypair(out, r);
#else
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_hybrid_kem_encapsulate(
    const uint8_t* public_key, size_t pk_len,
    CryptoKemEncapsResult* out) try {
    CL_OUT(out);
#if defined(CIPHERBIRD_HAS_PQ) && defined(CIPHERBIRD_HAS_NATIVE_COMBINERS)
    auto r = crypto::pq::HybridKem::encapsulate(sp(public_key, pk_len));
    return put_encaps(out, r);
#else
    (void)public_key; (void)pk_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_hybrid_kem_decapsulate(
    const uint8_t* ciphertext, size_t ct_len,
    const uint8_t* secret_key, size_t sk_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
#if defined(CIPHERBIRD_HAS_PQ) && defined(CIPHERBIRD_HAS_NATIVE_COMBINERS)
    auto r = crypto::pq::HybridKem::decapsulate(sp(ciphertext, ct_len), sp(secret_key, sk_len));
    return put_result(out, r);
#else
    (void)ciphertext; (void)ct_len; (void)secret_key; (void)sk_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

/* Hybrid KEM (X25519 + sntrup761) */
#ifdef CIPHERBIRD_HAS_NATIVE_COMBINERS
CRYPTO_API CryptoStatus cipherbird_sntrup_x25519_keygen(CryptoKeyPair* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_PQ
    auto r = crypto::pq::SntrupX25519::generate_keypair();
    return put_keypair(out, r);
#else
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS
#endif

#ifdef CIPHERBIRD_HAS_NATIVE_COMBINERS
CRYPTO_API CryptoStatus cipherbird_sntrup_x25519_encapsulate(
    const uint8_t* public_key, size_t pk_len,
    CryptoKemEncapsResult* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_PQ
    auto r = crypto::pq::SntrupX25519::encapsulate(sp(public_key, pk_len));
    return put_encaps(out, r);
#else
    (void)public_key; (void)pk_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS
#endif

#ifdef CIPHERBIRD_HAS_NATIVE_COMBINERS
CRYPTO_API CryptoStatus cipherbird_sntrup_x25519_decapsulate(
    const uint8_t* ciphertext, size_t ct_len,
    const uint8_t* secret_key, size_t sk_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_PQ
    auto r = crypto::pq::SntrupX25519::decapsulate(sp(ciphertext, ct_len), sp(secret_key, sk_len));
    return put_result(out, r);
#else
    (void)ciphertext; (void)ct_len; (void)secret_key; (void)sk_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS
#endif



CRYPTO_API CryptoStatus cipherbird_ml_dsa_keygen(int level, CryptoKeyPair* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_PQ
    auto r = crypto::pq::MlDsa::generate_keypair(to_dsa_level(level));
    return put_keypair(out, r);
#else
    (void)level;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_ml_dsa_sign(
    const uint8_t* msg, size_t msg_len,
    const uint8_t* secret_key, size_t sk_len, int level,
    CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_PQ
    auto r = crypto::pq::MlDsa::sign(sp(msg, msg_len), sp(secret_key, sk_len), to_dsa_level(level));
    return put_result(out, r);
#else
    (void)msg; (void)msg_len; (void)secret_key; (void)sk_len; (void)level;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_ml_dsa_verify(
    const uint8_t* msg, size_t msg_len,
    const uint8_t* sig, size_t sig_len,
    const uint8_t* public_key, size_t pk_len, int level) try {
#ifdef CIPHERBIRD_HAS_PQ
    auto r = crypto::pq::MlDsa::verify(sp(msg, msg_len), sp(sig, sig_len), sp(public_key, pk_len), to_dsa_level(level));
    return status_of(r);
#else
    (void)msg; (void)msg_len; (void)sig; (void)sig_len; (void)public_key; (void)pk_len; (void)level;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_hybrid_sig_keygen(CryptoKeyPair* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_PQ
    auto r = crypto::pq::HybridSig::generate_keypair();
    return put_keypair(out, r);
#else
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_hybrid_sig_sign(
    const uint8_t* msg, size_t msg_len,
    const uint8_t* secret_key, size_t sk_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_PQ
    auto r = crypto::pq::HybridSig::sign(sp(msg, msg_len), sp(secret_key, sk_len));
    return put_result(out, r);
#else
    (void)msg; (void)msg_len; (void)secret_key; (void)sk_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_hybrid_sig_verify(
    const uint8_t* msg, size_t msg_len,
    const uint8_t* sig, size_t sig_len,
    const uint8_t* public_key, size_t pk_len) try {
#ifdef CIPHERBIRD_HAS_PQ
    auto r = crypto::pq::HybridSig::verify(sp(msg, msg_len), sp(sig, sig_len), sp(public_key, pk_len));
    return status_of(r);
#else
    (void)msg; (void)msg_len; (void)sig; (void)sig_len; (void)public_key; (void)pk_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_slh_dsa_keygen(int level, int hash_family, CryptoKeyPair* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_PQ
    auto r = crypto::pq::SlhDsa::generate_keypair(to_slh_level(level), to_slh_hash(hash_family));
    return put_keypair(out, r);
#else
    (void)level; (void)hash_family;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_slh_dsa_sign(
    const uint8_t* msg, size_t msg_len,
    const uint8_t* secret_key, size_t sk_len, int level, int hash_family,
    CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_PQ
    auto r = crypto::pq::SlhDsa::sign(sp(msg, msg_len), sp(secret_key, sk_len), to_slh_level(level), to_slh_hash(hash_family));
    return put_result(out, r);
#else
    (void)msg; (void)msg_len; (void)secret_key; (void)sk_len; (void)level; (void)hash_family;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_slh_dsa_verify(
    const uint8_t* msg, size_t msg_len,
    const uint8_t* sig, size_t sig_len,
    const uint8_t* public_key, size_t pk_len, int level, int hash_family) try {
#ifdef CIPHERBIRD_HAS_PQ
    auto r = crypto::pq::SlhDsa::verify(sp(msg, msg_len), sp(sig, sig_len), sp(public_key, pk_len), to_slh_level(level), to_slh_hash(hash_family));
    return status_of(r);
#else
    (void)msg; (void)msg_len; (void)sig; (void)sig_len; (void)public_key; (void)pk_len; (void)level; (void)hash_family;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

}
#endif
