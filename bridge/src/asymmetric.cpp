/*
 * Asymmetric: Ed25519, X25519, box and sealed box.
 */
#include "internal.hpp"

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
#include <cipherbird/asymmetric.hpp>

extern "C" {

CRYPTO_API CryptoStatus cipherbird_ed25519_keygen(CryptoKeyPair* out) try {
    CL_OUT(out);
    auto kp = crypto::asymmetric::Ed25519::generate_keypair();
    return put_all(out, kp.public_key, kp.secret_key);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_ed25519_keygen_from_seed(const uint8_t* seed, size_t seed_len, CryptoKeyPair* out) try {
    CL_OUT(out);
    auto r = crypto::asymmetric::Ed25519::keypair_from_seed(sp(seed, seed_len));
    return put_keypair(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_ed25519_sign(
    const uint8_t* msg, size_t msg_len,
    const uint8_t* secret_key, size_t sk_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::asymmetric::Ed25519::sign(sp(msg, msg_len), sp(secret_key, sk_len));
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_ed25519_verify(
    const uint8_t* msg, size_t msg_len,
    const uint8_t* sig, size_t sig_len,
    const uint8_t* public_key, size_t pk_len) try {
    if (pk_len != crypto::asymmetric::Ed25519::PUBLIC_KEY_BYTES)
        return fail(CIPHERBIRD_E_ARGUMENT, "Ed25519: public key must be 32 bytes");
    if (!crypto::asymmetric::Ed25519::verify(sp(msg, msg_len), sp(sig, sig_len), sp(public_key, pk_len)))
        return fail(CIPHERBIRD_E_VERIFY, "Ed25519: signature verification failed");
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_x25519_keygen(CryptoKeyPair* out) try {
    CL_OUT(out);
    auto kp = crypto::asymmetric::X25519::generate_keypair();
    return put_all(out, kp.public_key, kp.secret_key);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_x25519_shared_secret(
    const uint8_t* our_secret, size_t our_len,
    const uint8_t* their_public, size_t their_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::asymmetric::X25519::shared_secret(sp(our_secret, our_len), sp(their_public, their_len));
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_box_keygen(CryptoKeyPair* out) try {
    CL_OUT(out);
    auto kp = crypto::asymmetric::Box::generate_keypair();
    return put_all(out, kp.public_key, kp.secret_key);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_box_encrypt(
    const uint8_t* plaintext, size_t pt_len,
    const uint8_t* recipient_pub, size_t rpub_len,
    const uint8_t* sender_sec, size_t ssec_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::asymmetric::Box::encrypt(sp(plaintext, pt_len), sp(recipient_pub, rpub_len), sp(sender_sec, ssec_len));
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_box_decrypt(
    const uint8_t* ciphertext, size_t ct_len,
    const uint8_t* sender_pub, size_t spub_len,
    const uint8_t* recipient_sec, size_t rsec_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::asymmetric::Box::decrypt(sp(ciphertext, ct_len), sp(sender_pub, spub_len), sp(recipient_sec, rsec_len));
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_sealedbox_encrypt(
    const uint8_t* plaintext, size_t pt_len,
    const uint8_t* recipient_pub, size_t rpub_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::asymmetric::SealedBox::encrypt(sp(plaintext, pt_len), sp(recipient_pub, rpub_len));
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_sealedbox_decrypt(
    const uint8_t* ciphertext, size_t ct_len,
    const uint8_t* recipient_pub, size_t rpub_len,
    const uint8_t* recipient_sec, size_t rsec_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::asymmetric::SealedBox::decrypt(sp(ciphertext, ct_len), sp(recipient_pub, rpub_len), sp(recipient_sec, rsec_len));
    return put_result(out, r);
} CL_STATUS

}
#endif
