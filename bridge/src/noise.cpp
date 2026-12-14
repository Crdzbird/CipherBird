/*
 * Noise XX: the mutually authenticated secure channel.
 */
#include "internal.hpp"

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
#include <cipherbird/noise.hpp>

extern "C" {

namespace {
struct NoiseImpl {
    std::optional<crypto::NoiseXX>          hs;
    std::optional<crypto::NoiseXX::Session> session;
};
} // anonymous namespace

CRYPTO_API CryptoNoiseHandle cipherbird_noise_create(
    int initiator,
    const uint8_t* static_public, size_t static_public_len,
    const uint8_t* static_secret, size_t static_secret_len,
    const uint8_t* prologue, size_t prologue_len) try
{
    if (!static_public || static_public_len != 32 ||
        !static_secret || static_secret_len != 32)
        return nullptr;
    crypto::asymmetric::EncryptionKeyPair kp;
    kp.public_key = crypto::SecureBuffer(static_public, static_public_len);
    kp.secret_key = crypto::SecureBuffer(static_secret, static_secret_len);
    auto* impl = new NoiseImpl{};
    impl->hs.emplace(initiator != 0
        ? crypto::NoiseXX::initiator(kp, sp(prologue, prologue_len))
        : crypto::NoiseXX::responder(kp, sp(prologue, prologue_len)));
    return static_cast<CryptoNoiseHandle>(impl);
} CL_FAIL_PTR

CRYPTO_API CryptoBufferResult cipherbird_noise_write_message(
    CryptoNoiseHandle h, const uint8_t* payload, size_t payload_len) try
{
    if (!h) return err_buf("null handle");
    auto* impl = static_cast<NoiseImpl*>(h);
    if (!impl->hs) return err_buf("Noise: state already split");
    auto r = impl->hs->write_message(sp(payload, payload_len));
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_noise_read_message(
    CryptoNoiseHandle h, const uint8_t* message, size_t message_len) try
{
    if (!h) return err_buf("null handle");
    auto* impl = static_cast<NoiseImpl*>(h);
    if (!impl->hs) return err_buf("Noise: state already split");
    auto r = impl->hs->read_message(sp(message, message_len));
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
} CL_FAIL_BUFRES

CRYPTO_API int cipherbird_noise_handshake_finished(CryptoNoiseHandle h) try {
    if (!h) return 0;
    auto* impl = static_cast<NoiseImpl*>(h);
    if (!impl->hs) return 1;  // split already happened, so it finished
    return impl->hs->handshake_finished() ? 1 : 0;
} CL_FAIL_INT

CRYPTO_API CryptoBufferResult cipherbird_noise_handshake_hash(
    CryptoNoiseHandle h) try
{
    if (!h) return err_buf("null handle");
    auto* impl = static_cast<NoiseImpl*>(h);
    if (!impl->hs) return err_buf("Noise: state already split");
    auto span = impl->hs->handshake_hash();
    return ok_buf(crypto::SecureBuffer(span.data(), span.size()));
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_noise_remote_static(
    CryptoNoiseHandle h) try
{
    if (!h) return err_buf("null handle");
    auto* impl = static_cast<NoiseImpl*>(h);
    if (!impl->hs) return err_buf("Noise: state already split");
    const auto& rs = impl->hs->remote_static();
    if (rs.size() != 32) return err_buf("Noise: remote static not yet known");
    return ok_buf(rs);
} CL_FAIL_BUFRES

CRYPTO_API int cipherbird_noise_split(CryptoNoiseHandle h) try {
    if (!h) return 0;
    auto* impl = static_cast<NoiseImpl*>(h);
    if (!impl->hs || impl->session) return 0;
    auto r = impl->hs->into_session();
    if (r.is_err()) return 0;
    // Preserve the handshake state for hash queries but keep the session
    // authoritative for records; hs is retained (hash/remote_static stay
    // readable), further handshake calls are rejected by finished checks.
    impl->session.emplace(std::move(r.value()));
    return 1;
} CL_FAIL_INT

CRYPTO_API CryptoBufferResult cipherbird_noise_encrypt(
    CryptoNoiseHandle h, const uint8_t* plaintext, size_t pt_len,
    const uint8_t* ad, size_t ad_len) try
{
    if (!h) return err_buf("null handle");
    auto* impl = static_cast<NoiseImpl*>(h);
    if (!impl->session) return err_buf("Noise: not split yet");
    auto r = impl->session->send.encrypt(sp(plaintext, pt_len), sp(ad, ad_len));
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_noise_decrypt(
    CryptoNoiseHandle h, const uint8_t* ciphertext, size_t ct_len,
    const uint8_t* ad, size_t ad_len) try
{
    if (!h) return err_buf("null handle");
    auto* impl = static_cast<NoiseImpl*>(h);
    if (!impl->session) return err_buf("Noise: not split yet");
    auto r = impl->session->recv.decrypt(sp(ciphertext, ct_len), sp(ad, ad_len));
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
} CL_FAIL_BUFRES

// ABI-SAFE: CL_FAIL_BUFRES keeps any C++ exception from crossing the boundary.
// Re-entrant: reads the recv key, mutates nothing — see the header for the
// ordering and single-use duties this hands to the caller.
CRYPTO_API CryptoBufferResult cipherbird_noise_decrypt_at(
    CryptoNoiseHandle h, uint64_t nonce_counter,
    const uint8_t* ciphertext, size_t ct_len,
    const uint8_t* ad, size_t ad_len) try
{
    if (!h) return err_buf("null handle");
    auto* impl = static_cast<NoiseImpl*>(h);
    if (!impl->session) return err_buf("Noise: not split yet");
    auto r = impl->session->recv.decrypt_at(nonce_counter, sp(ciphertext, ct_len),
                                            sp(ad, ad_len));
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
} CL_FAIL_BUFRES

CRYPTO_API void cipherbird_noise_free(CryptoNoiseHandle h) {
    delete static_cast<NoiseImpl*>(h);
}

}
#endif
