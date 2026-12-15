/*
 * Session: the post-quantum forward-secret ratchet (hybrid KEM Double
 * Ratchet).
 */
#include "internal.hpp"

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
#include <cipherbird/session.hpp>

extern "C" {

#if defined(CIPHERBIRD_HAS_PQ) && defined(CIPHERBIRD_HAS_NATIVE_COMBINERS)
struct cipherbird_session_s { crypto::Session session; };

CRYPTO_API CryptoStatus cipherbird_session_generate_prekey(CryptoKeyPair* out) try {
    CL_OUT(out);
    auto r = crypto::Session::generate_prekey();
    return put_keypair(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_session_initiate(
    const uint8_t* prekey_public, size_t pk_len,
    CryptoSession* out) try {
    CL_OUT(out);
    auto r = crypto::Session::initiate(sp(prekey_public, pk_len));
    if (r.is_err()) return fail_from(r.error().message);
    *out = new cipherbird_session_s{ std::move(r.value()) };
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_session_handshake(CryptoSession h, CryptoBuffer* out) try {
    CL_OUT(out);
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "session: null handle");
    return put(out, h->session.handshake());
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_session_accept(
    const uint8_t* handshake, size_t hs_len,
    const uint8_t* prekey_public, size_t pk_len,
    const uint8_t* prekey_secret, size_t sk_len,
    CryptoSession* out) try {
    CL_OUT(out);
    crypto::pq::HybridKem::KeyPair kp{
        sbuf(prekey_public, pk_len),
        sbuf(prekey_secret, sk_len) };
    auto r = crypto::Session::accept(sp(handshake, hs_len), kp);
    if (r.is_err()) return fail_from(r.error().message);
    *out = new cipherbird_session_s{ std::move(r.value()) };
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_session_encrypt(
    CryptoSession h, const uint8_t* pt, size_t pt_len, const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "session: null handle");
    auto r = h->session.encrypt(sp(pt, pt_len), opt_sp(aad, aad_len));
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_session_decrypt(
    CryptoSession h, const uint8_t* msg, size_t msg_len, const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "session: null handle");
    auto r = h->session.decrypt(sp(msg, msg_len), opt_sp(aad, aad_len));
    return put_result(out, r);
} CL_STATUS

CRYPTO_API void cipherbird_session_free(CryptoSession h) { delete h; }

#else /* PQ disabled, ABI-stable stubs */
CRYPTO_API CryptoStatus cipherbird_session_generate_prekey(CryptoKeyPair* out) {
    CL_OUT(out); return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile); }
CRYPTO_API CryptoStatus cipherbird_session_initiate(const uint8_t*, size_t, CryptoSession* out) {
    CL_OUT(out); return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile); }
CRYPTO_API CryptoStatus cipherbird_session_handshake(CryptoSession, CryptoBuffer* out) {
    CL_OUT(out); return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile); }
CRYPTO_API CryptoStatus cipherbird_session_accept(const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, size_t, CryptoSession* out) {
    CL_OUT(out); return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile); }
CRYPTO_API CryptoStatus cipherbird_session_encrypt(CryptoSession, const uint8_t*, size_t, const uint8_t*, size_t, CryptoBuffer* out) {
    CL_OUT(out); return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile); }
CRYPTO_API CryptoStatus cipherbird_session_decrypt(CryptoSession, const uint8_t*, size_t, const uint8_t*, size_t, CryptoBuffer* out) {
    CL_OUT(out); return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile); }
CRYPTO_API void cipherbird_session_free(CryptoSession) {}
#endif

}
#endif
