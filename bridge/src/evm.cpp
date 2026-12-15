/*
 * EVM and Bitcoin interop: Keccak-256, RIPEMD-160 and secp256k1 ECDSA.
 */
#include "internal.hpp"

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
#include <cipherbird/keccak.hpp>
#include <cipherbird/ripemd160.hpp>
#include <cipherbird/secp256k1.hpp>

extern "C" {

CRYPTO_API CryptoStatus cipherbird_keccak256(const uint8_t* msg, size_t msg_len, CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::hash::Keccak256::digest(sp(msg, msg_len));
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_ripemd160(const uint8_t* msg, size_t msg_len, CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::hash::Ripemd160::digest(sp(msg, msg_len));
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_secp256k1_keygen(CryptoKeyPair* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_SECP256K1
    auto kp = crypto::ec::Secp256k1::generate_keypair();
    return put_all(out, kp.public_key, kp.secret_key);
#else
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_secp256k1_pubkey(
    const uint8_t* secret_key, size_t sk_len, int compressed,
    CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_SECP256K1
    auto r = crypto::ec::Secp256k1::public_key(sp(secret_key, sk_len), compressed != 0);
    return put_result(out, r);
#else
    (void)secret_key; (void)sk_len; (void)compressed;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_secp256k1_sign(
    const uint8_t* digest32, const uint8_t* secret_key, size_t sk_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_SECP256K1
    auto r = crypto::ec::Secp256k1::sign(sp(digest32, 32), sp(secret_key, sk_len));
    return put_result(out, r);
#else
    (void)digest32; (void)secret_key; (void)sk_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_secp256k1_verify(
    const uint8_t* digest32,
    const uint8_t* sig, size_t sig_len,
    const uint8_t* public_key, size_t pk_len) try {
#ifdef CIPHERBIRD_HAS_SECP256K1
    if (pk_len != 33 && pk_len != 65)
        return fail(CIPHERBIRD_E_ARGUMENT, "secp256k1: public key must be 33 or 65 bytes");
    if (!crypto::ec::Secp256k1::verify(sp(digest32, 32), sp(sig, sig_len),
                                       sp(public_key, pk_len)))
        return fail(CIPHERBIRD_E_VERIFY, "secp256k1: signature verification failed");
    return succeed();
#else
    (void)digest32; (void)sig; (void)sig_len; (void)public_key; (void)pk_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_secp256k1_recover(
    const uint8_t* digest32, const uint8_t* sig65,
    CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_SECP256K1
    auto r = crypto::ec::Secp256k1::recover(sp(digest32, 32), sp(sig65, 65));
    return put_result(out, r);
#else
    (void)digest32; (void)sig65;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

}
#endif
