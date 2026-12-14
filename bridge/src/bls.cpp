/*
 * BLS12-381 signatures.
 */
#include "internal.hpp"

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
#include <cipherbird/bls.hpp>

extern "C" {

CRYPTO_API CryptoKeyPair cipherbird_bls_keygen(void) try {
#ifdef CIPHERBIRD_HAS_BLS
    auto r = crypto::bls::Bls12381::generate_keypair();
    if (r.is_err()) return { null_buf(), null_buf() };
    return { to_cbuf(r.value().public_key), to_cbuf(r.value().secret_key) };
#else
    return { null_buf(), null_buf() };
#endif
} CL_FAIL_KP

CRYPTO_API CryptoKeyPair cipherbird_bls_keygen_from_ikm(const uint8_t* ikm, size_t ikm_len) try {
#ifdef CIPHERBIRD_HAS_BLS
    auto r = crypto::bls::Bls12381::generate_keypair_from_ikm(sp(ikm, ikm_len));
    if (r.is_err()) return { null_buf(), null_buf() };
    return { to_cbuf(r.value().public_key), to_cbuf(r.value().secret_key) };
#else
    (void)ikm; (void)ikm_len;
    return { null_buf(), null_buf() };
#endif
} CL_FAIL_KP

CRYPTO_API CryptoBufferResult cipherbird_bls_sign(
    const uint8_t* msg, size_t msg_len,
    const uint8_t* secret_key, size_t sk_len) try {
#ifdef CIPHERBIRD_HAS_BLS
    auto r = crypto::bls::Bls12381::sign(sp(msg, msg_len), sp(secret_key, sk_len));
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
#else
    (void)msg; (void)msg_len; (void)secret_key; (void)sk_len;
    return err_buf("BLS not enabled (build with -DCIPHERBIRD_BLS=ON)");
#endif
} CL_FAIL_BUFRES

CRYPTO_API int cipherbird_bls_verify(
    const uint8_t* msg, size_t msg_len,
    const uint8_t* sig, size_t sig_len,
    const uint8_t* public_key, size_t pk_len) try {
#ifdef CIPHERBIRD_HAS_BLS
    auto r = crypto::bls::Bls12381::verify(sp(msg, msg_len), sp(sig, sig_len), sp(public_key, pk_len));
    return r.is_ok() ? 1 : 0;
#else
    (void)msg; (void)msg_len; (void)sig; (void)sig_len; (void)public_key; (void)pk_len;
    return 0;
#endif
} CL_FAIL_INT

CRYPTO_API CryptoBufferResult cipherbird_bls_aggregate(
    const uint8_t* const* sigs, const size_t* sig_lens, size_t count) try {
#ifdef CIPHERBIRD_HAS_BLS
    std::vector<std::span<const uint8_t>> sig_spans;
    sig_spans.reserve(count);
    for (size_t i = 0; i < count; ++i)
        sig_spans.push_back(sp(sigs[i], sig_lens[i]));
    auto r = crypto::bls::Bls12381::aggregate_signatures(sig_spans);
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
#else
    (void)sigs; (void)sig_lens; (void)count;
    return err_buf("BLS not enabled");
#endif
} CL_FAIL_BUFRES

CRYPTO_API int cipherbird_bls_aggregate_verify(
    const uint8_t* const* msgs, const size_t* msg_lens,
    const uint8_t* const* pks,  const size_t* pk_lens,
    size_t count,
    const uint8_t* agg_sig, size_t agg_sig_len) try {
#ifdef CIPHERBIRD_HAS_BLS
    std::vector<std::span<const uint8_t>> msg_spans, pk_spans;
    msg_spans.reserve(count);
    pk_spans.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        msg_spans.push_back(sp(msgs[i], msg_lens[i]));
        pk_spans.push_back(sp(pks[i], pk_lens[i]));
    }
    auto r = crypto::bls::Bls12381::aggregate_verify(msg_spans, pk_spans, sp(agg_sig, agg_sig_len));
    return r.is_ok() ? 1 : 0;
#else
    (void)msgs; (void)msg_lens; (void)pks; (void)pk_lens; (void)count; (void)agg_sig; (void)agg_sig_len;
    return 0;
#endif
} CL_FAIL_INT

}
#endif
