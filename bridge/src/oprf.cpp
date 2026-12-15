/*
 * OPRF: the oblivious pseudorandom function (RFC 9497).
 */
#include "internal.hpp"

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
#include <cipherbird/oprf.hpp>

extern "C" {

CRYPTO_API void cipherbird_oprf_blind_free(CryptoOprfBlind* b) {
    if (!b) return;
    cipherbird_buffer_free(&b->blind);
    cipherbird_buffer_free(&b->blinded_element);
}

CRYPTO_API CryptoStatus cipherbird_oprf_derive_keypair(
    const uint8_t* seed, size_t seed_len, const uint8_t* info, size_t info_len,
    CryptoKeyPair* out) try {
    CL_OUT(out);
    auto r = crypto::Oprf::derive_keypair(sp(seed, seed_len), sp(info, info_len));
    return put_keypair(out, r);
} CL_STATUS

static CryptoStatus oprf_blind_out(CryptoOprfBlind* out, crypto::Result<crypto::Oprf::BlindResult>&& r) {
    if (r.is_err()) return fail_from(r.error().message);
    return put_all(out, r.value().blind, r.value().blinded_element);
}

CRYPTO_API CryptoStatus cipherbird_oprf_blind(const uint8_t* input, size_t input_len, CryptoOprfBlind* out) try {
    CL_OUT(out);
    return oprf_blind_out(out, crypto::Oprf::blind(sp(input, input_len)));
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_oprf_blind_with_scalar(
    const uint8_t* input, size_t input_len, const uint8_t* blind, size_t blind_len,
    CryptoOprfBlind* out) try {
    CL_OUT(out);
    return oprf_blind_out(out, crypto::Oprf::blind_with_scalar(sp(input, input_len), sp(blind, blind_len)));
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_oprf_blind_evaluate(
    const uint8_t* sk, size_t sk_len, const uint8_t* blinded_element, size_t be_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::Oprf::blind_evaluate(sp(sk, sk_len), sp(blinded_element, be_len));
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_oprf_finalize(
    const uint8_t* input, size_t input_len, const uint8_t* blind, size_t blind_len,
    const uint8_t* evaluated_element, size_t ee_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::Oprf::finalize(sp(input, input_len), sp(blind, blind_len), sp(evaluated_element, ee_len));
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_oprf_evaluate(
    const uint8_t* sk, size_t sk_len, const uint8_t* input, size_t input_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::Oprf::evaluate(sp(sk, sk_len), sp(input, input_len));
    return put_result(out, r);
} CL_STATUS

}
#endif
