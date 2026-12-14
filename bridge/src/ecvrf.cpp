/*
 * ECVRF: the verifiable random function (RFC 9381).
 */
#include "internal.hpp"

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
#include <cipherbird/ecvrf.hpp>

extern "C" {

CRYPTO_API CryptoKeyPair cipherbird_ecvrf_keygen(void) try {
    auto kp = crypto::Ecvrf::generate_keypair();
    return { to_cbuf(kp.public_key), to_cbuf(kp.secret_key) };
} CL_FAIL_KP

CRYPTO_API CryptoBufferResult cipherbird_ecvrf_public_key(const uint8_t* sk, size_t sk_len) try {
    if (sk_len != crypto::Ecvrf::SK_BYTES) return err_buf("ECVRF: secret key must be 32 bytes");
    return ok_buf(crypto::Ecvrf::derive_public_key(sp(sk, sk_len)));
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_ecvrf_prove(
    const uint8_t* sk, size_t sk_len, const uint8_t* alpha, size_t alpha_len) try {
    auto r = crypto::Ecvrf::prove(sp(sk, sk_len), sp(alpha, alpha_len));
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_ecvrf_proof_to_hash(const uint8_t* pi, size_t pi_len) try {
    auto r = crypto::Ecvrf::proof_to_hash(sp(pi, pi_len));
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_ecvrf_verify(
    const uint8_t* pk, size_t pk_len, const uint8_t* alpha, size_t alpha_len,
    const uint8_t* pi, size_t pi_len) try {
    auto r = crypto::Ecvrf::verify(sp(pk, pk_len), sp(alpha, alpha_len), sp(pi, pi_len));
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
} CL_FAIL_BUFRES

}
#endif
