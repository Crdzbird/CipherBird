/*
 * Noise XX: the mutually authenticated secure channel.
 */
#include "internal.hpp"

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
#include <cipherbird/noise.hpp>

extern "C" {

struct cipherbird_noise_s {
    std::optional<crypto::NoiseXX> hs;
    std::optional<crypto::NoiseXX::Session> session;
};

CRYPTO_API CryptoStatus cipherbird_noise_create(
    int initiator,
    const uint8_t* static_public, size_t static_public_len,
    const uint8_t* static_secret, size_t static_secret_len,
    const uint8_t* prologue, size_t prologue_len,
    CryptoNoiseHandle* out) try {
    CL_OUT(out);
    if (!static_public || static_public_len != 32 ||
        !static_secret || static_secret_len != 32)
        return fail(CIPHERBIRD_E_ARGUMENT, "Noise: static keys must be 32 bytes");
    crypto::asymmetric::EncryptionKeyPair kp;
    kp.public_key = crypto::SecureBuffer(static_public, static_public_len);
    kp.secret_key = crypto::SecureBuffer(static_secret, static_secret_len);
    auto impl = std::make_unique<cipherbird_noise_s>();
    impl->hs.emplace(initiator != 0
        ? crypto::NoiseXX::initiator(kp, sp(prologue, prologue_len))
        : crypto::NoiseXX::responder(kp, sp(prologue, prologue_len)));
    *out = impl.release();
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_noise_write_message(
    CryptoNoiseHandle h, const uint8_t* payload, size_t payload_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!h) return fail_from("null handle");
    if (!h->hs) return fail_from("Noise: state already split");
    auto r = h->hs->write_message(sp(payload, payload_len));
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_noise_read_message(
    CryptoNoiseHandle h, const uint8_t* message, size_t message_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!h) return fail_from("null handle");
    if (!h->hs) return fail_from("Noise: state already split");
    auto r = h->hs->read_message(sp(message, message_len));
    return put_result(out, r);
} CL_STATUS

CRYPTO_API int cipherbird_noise_handshake_finished(CryptoNoiseHandle h) try {
    if (!h) return 0;
    if (!h->hs) return 1;
    return h->hs->handshake_finished() ? 1 : 0;
} catch (...) { return 0; }

CRYPTO_API CryptoStatus cipherbird_noise_handshake_hash(
    CryptoNoiseHandle h,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!h) return fail_from("null handle");
    if (!h->hs) return fail_from("Noise: state already split");
    auto span = h->hs->handshake_hash();
    return put(out, crypto::SecureBuffer(span.data(), span.size()));
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_noise_remote_static(
    CryptoNoiseHandle h,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!h) return fail_from("null handle");
    if (!h->hs) return fail_from("Noise: state already split");
    const auto& rs = h->hs->remote_static();
    if (rs.size() != 32) return fail_from("Noise: remote static not yet known");
    return put(out, rs);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_noise_split(CryptoNoiseHandle h) try {
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "null handle");
    if (!h->hs || h->session) return fail(CIPHERBIRD_E_STATE, "Noise: state already split");
    auto r = h->hs->into_session();
    if (r.is_err()) return fail(CIPHERBIRD_E_STATE, r.error().message);
    /* Preserve the handshake state for hash queries but keep the session
     * authoritative for records; hs is retained (hash/remote_static stay
     * readable), further handshake calls are rejected by finished checks. */
    h->session.emplace(std::move(r.value()));
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_noise_encrypt(
    CryptoNoiseHandle h, const uint8_t* plaintext, size_t pt_len,
    const uint8_t* ad, size_t ad_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!h) return fail_from("null handle");
    if (!h->session) return fail_from("Noise: not split yet");
    auto r = h->session->send.encrypt(sp(plaintext, pt_len), sp(ad, ad_len));
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_noise_decrypt(
    CryptoNoiseHandle h, const uint8_t* ciphertext, size_t ct_len,
    const uint8_t* ad, size_t ad_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!h) return fail_from("null handle");
    if (!h->session) return fail_from("Noise: not split yet");
    auto r = h->session->recv.decrypt(sp(ciphertext, ct_len), sp(ad, ad_len));
    return put_result(out, r);
} CL_STATUS

/* CL_STATUS keeps any C++ exception from crossing the boundary.
 * Re-entrant: reads the recv key and mutates nothing; see the header for the
 * ordering and single-use duties this hands to the caller. */
CRYPTO_API CryptoStatus cipherbird_noise_decrypt_at(
    CryptoNoiseHandle h, uint64_t nonce_counter,
    const uint8_t* ciphertext, size_t ct_len,
    const uint8_t* ad, size_t ad_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!h) return fail_from("null handle");
    if (!h->session) return fail_from("Noise: not split yet");
    auto r = h->session->recv.decrypt_at(nonce_counter, sp(ciphertext, ct_len),
                                            sp(ad, ad_len));
    return put_result(out, r);
} CL_STATUS

CRYPTO_API void cipherbird_noise_free(CryptoNoiseHandle h) {
    delete h;
}

}
#endif
