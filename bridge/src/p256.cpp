/*
 * P-256 ECDSA with SHA-256 (ES256).
 */
#include "internal.hpp"

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
#include <cipherbird/p256.hpp>

extern "C" {

#ifdef CIPHERBIRD_HAS_P256
namespace {
/** secret key (32) followed by public key (65) in one buffer. */
CryptoStatus p256_pair_buf(CryptoBuffer* out, const crypto::Result<crypto::ec::P256KeyPair>& r) {
    if (r.is_err()) return fail_from(r.error().message);
    using P = crypto::ec::P256;
    crypto::SecureBuffer both(P::SECRET_KEY_BYTES + P::PUBLIC_KEY_BYTES);
    std::memcpy(both.data(), r.value().secret_key.data(), P::SECRET_KEY_BYTES);
    std::memcpy(both.data() + P::SECRET_KEY_BYTES, r.value().public_key.data(), P::PUBLIC_KEY_BYTES);
    return put(out, both);
}
}
#endif

CRYPTO_API int cipherbird_p256_available(void) try {
#ifdef CIPHERBIRD_HAS_P256
    if (!crypto::ec::P256::available()) return 0;
    return crypto::ec::P256::DETERMINISTIC_NONCES ? 2 : 1;
#else
    return 0;
#endif
} catch (...) { return 0; }

CRYPTO_API CryptoStatus cipherbird_p256_keygen(CryptoKeyPair* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_P256
    auto kp = crypto::ec::P256::generate_keypair();
    return put_keypair(out, kp);
#else
    return fail(CIPHERBIRD_E_UNAVAILABLE, "p256 not enabled in this build");
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_p256_public_key(const uint8_t* secret_key, size_t sk_len, CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_P256
    if (!secret_key) return fail(CIPHERBIRD_E_ARGUMENT, "p256: secret key must be 32 bytes");
    auto r = crypto::ec::P256::public_key(sp(secret_key, sk_len));
    return put_result(out, r);
#else
    (void)secret_key; (void)sk_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, "p256 not enabled in this build");
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_p256_sign(
    const uint8_t* secret_key, size_t sk_len, const uint8_t* message, size_t msg_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_P256
    if (!secret_key) return fail(CIPHERBIRD_E_ARGUMENT, "p256: secret key must be 32 bytes");
    if (!message && msg_len != 0) return fail(CIPHERBIRD_E_ARGUMENT, "p256: message is NULL");
    auto r = crypto::ec::P256::sign(sp(secret_key, sk_len), opt_sp(message, msg_len));
    return put_result(out, r);
#else
    (void)secret_key; (void)sk_len; (void)message; (void)msg_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, "p256 not enabled in this build");
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_p256_verify(
    const uint8_t* public_key, size_t pk_len, const uint8_t* message, size_t msg_len,
    const uint8_t* signature, size_t sig_len) try {
#ifdef CIPHERBIRD_HAS_P256
    if (!public_key || (!signature && sig_len != 0) || (!message && msg_len != 0))
        return fail(CIPHERBIRD_E_ARGUMENT, "p256: public key, signature or message is NULL");
    if (pk_len != 65)
        return fail(CIPHERBIRD_E_ARGUMENT, "p256: public key must be 65 bytes (uncompressed)");
    if (!crypto::ec::P256::verify(sp(public_key, pk_len),
                                  opt_sp(message, msg_len),
                                  sp(signature, sig_len)))
        return fail(CIPHERBIRD_E_VERIFY, "p256: signature verification failed");
    return succeed();
#else
    (void)public_key; (void)pk_len; (void)message; (void)msg_len; (void)signature; (void)sig_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, "p256 not enabled in this build");
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_p256_import_pkcs8_der(const uint8_t* der, size_t der_len, CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_P256
    if (!der) return fail(CIPHERBIRD_E_ARGUMENT, "p256: PKCS#8 input has an unsupported size");
    return p256_pair_buf(out, crypto::ec::P256::from_pkcs8_der(sp(der, der_len)));
#else
    (void)der; (void)der_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, "p256 not enabled in this build");
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_p256_import_pkcs8_pem(const uint8_t* pem, size_t pem_len, CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_P256
    if (!pem) return fail(CIPHERBIRD_E_ARGUMENT, "p256: PKCS#8 input has an unsupported size");
    return p256_pair_buf(out, crypto::ec::P256::from_pkcs8_pem(sp(pem, pem_len)));
#else
    (void)pem; (void)pem_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, "p256 not enabled in this build");
#endif
} CL_STATUS

}
#endif
