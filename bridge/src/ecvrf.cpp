/*
 * ECVRF: the verifiable random function (RFC 9381).
 */
#include "internal.hpp"

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
#include <cipherbird/ecvrf.hpp>

extern "C" {

CRYPTO_API CryptoStatus cipherbird_ecvrf_keygen(CryptoKeyPair* out) try {
    CL_OUT(out);
    auto kp = crypto::Ecvrf::generate_keypair();
    return put_all(out, kp.public_key, kp.secret_key);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_ecvrf_public_key(const uint8_t* sk, size_t sk_len, CryptoBuffer* out) try {
    CL_OUT(out);
    if (sk_len != crypto::Ecvrf::SK_BYTES) return fail(CIPHERBIRD_E_ARGUMENT, "ECVRF: secret key must be 32 bytes");
    return put(out, crypto::Ecvrf::derive_public_key(sp(sk, sk_len)));
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_ecvrf_prove(
    const uint8_t* sk, size_t sk_len, const uint8_t* alpha, size_t alpha_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::Ecvrf::prove(sp(sk, sk_len), sp(alpha, alpha_len));
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_ecvrf_proof_to_hash(const uint8_t* pi, size_t pi_len, CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::Ecvrf::proof_to_hash(sp(pi, pi_len));
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_ecvrf_verify(
    const uint8_t* pk, size_t pk_len, const uint8_t* alpha, size_t alpha_len,
    const uint8_t* pi, size_t pi_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (pk_len != crypto::Ecvrf::PT_BYTES) return fail(CIPHERBIRD_E_ARGUMENT, "ECVRF: public key must be 32 bytes");
    if (pi_len != crypto::Ecvrf::PROOF_BYTES) return fail(CIPHERBIRD_E_ARGUMENT, "ECVRF: proof must be 80 bytes");
    auto r = crypto::Ecvrf::verify(sp(pk, pk_len), sp(alpha, alpha_len), sp(pi, pi_len));
    if (r.is_err()) return fail(CIPHERBIRD_E_VERIFY, r.error().message);
    return put(out, r.value());
} CL_STATUS

}
#endif
