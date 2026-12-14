/*
 * Symmetric encryption: XChaCha20-Poly1305, the committing AEAD,
 * AES-256-GCM and SecretStream.
 */
#include "internal.hpp"

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
#include <cipherbird/hash.hpp>
#include <cipherbird/symmetric.hpp>
#include <cipherbird/committing.hpp>
#include <cipherbird/paseto.hpp>
#include <cipherbird/cb1_token.hpp>
#ifdef CIPHERBIRD_PASETO_TEST_NONCE
#include "token_helpers.hpp"
#endif

namespace {
#ifdef CIPHERBIRD_PASETO_TEST_NONCE
using PasetoV4 = crypto::paseto::V4Local;

inline int paseto_rc(PasetoV4::Status s) noexcept {
    switch (s) {
        case PasetoV4::Status::ok:       return CIPHERBIRD_PASETO_OK;
        case PasetoV4::Status::invalid:  return CIPHERBIRD_PASETO_ERR_INVALID;
        case PasetoV4::Status::argument: return CIPHERBIRD_PASETO_ERR_ARGUMENT;
        case PasetoV4::Status::internal: return CIPHERBIRD_PASETO_ERR_INTERNAL;
    }
    return CIPHERBIRD_PASETO_ERR_INTERNAL;
}

inline std::span<const uint8_t> paseto_in(const uint8_t* p, size_t n) noexcept {
    return n ? std::span<const uint8_t>(p, n) : std::span<const uint8_t>{};
}

inline std::span<uint8_t> paseto_out(uint8_t* p, size_t n) noexcept {
    return n ? std::span<uint8_t>(p, n) : std::span<uint8_t>{};
}
#endif

inline bool paseto_bad(const void* p, size_t n) noexcept { return p == nullptr && n != 0; }
}

struct StreamEncImpl { crypto::symmetric::SecretStream::Encryptor enc; };
struct StreamDecImpl { crypto::symmetric::SecretStream::Decryptor dec; };

extern "C" {

CRYPTO_API CryptoBufferResult cipherbird_sym_keygen(void) try {
    return ok_buf(crypto::symmetric::XChaCha20Poly1305::generate_key());
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_xchacha20_encrypt(
    const uint8_t* plaintext, size_t pt_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* aad, size_t aad_len) try
{
    auto r = crypto::symmetric::XChaCha20Poly1305::encrypt(
        sp(plaintext, pt_len), sp(key, key_len),
        aad ? sp(aad, aad_len) : std::span<const uint8_t>{});
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_xchacha20_decrypt(
    const uint8_t* ciphertext, size_t ct_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* aad, size_t aad_len) try
{
    auto r = crypto::symmetric::XChaCha20Poly1305::decrypt(
        sp(ciphertext, ct_len), sp(key, key_len),
        aad ? sp(aad, aad_len) : std::span<const uint8_t>{});
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
} CL_FAIL_BUFRES

#ifdef CIPHERBIRD_PASETO_TEST_NONCE
CRYPTO_API int cipherbird_paseto_v4_local_encrypt_with_nonce_for_testing(
    uint8_t* out, size_t out_cap, size_t* out_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* msg, size_t msg_len,
    const uint8_t* footer, size_t footer_len,
    const uint8_t* implicit, size_t implicit_len,
    const uint8_t* nonce, size_t nonce_len) try
{
    if (out_len) *out_len = 0;
    if (!out_len || !out || !key || !nonce || paseto_bad(msg, msg_len) ||
        paseto_bad(footer, footer_len) || paseto_bad(implicit, implicit_len))
        return CIPHERBIRD_PASETO_ERR_ARGUMENT;
    size_t n = 0;
    const auto s = PasetoV4::seal_with_nonce_for_testing(
        paseto_out(out, out_cap), n, paseto_in(key, key_len), paseto_in(msg, msg_len),
        paseto_in(footer, footer_len), paseto_in(implicit, implicit_len),
        paseto_in(nonce, nonce_len));
    *out_len = n;
    return paseto_rc(s);
} CL_FAIL_PASETO
#endif

CRYPTO_API int cipherbird_blake2b_keyed_into(uint8_t* out, size_t out_len,
                                            const uint8_t* msg, size_t msg_len,
                                            const uint8_t* key, size_t key_len) try {
    using B = crypto::hash::Blake2b;
    if (!out || out_len < B::OUT_BYTES_MIN || out_len > B::OUT_BYTES_MAX ||
        (key_len != 0 && (key_len < B::KEY_BYTES_MIN || key_len > B::KEY_BYTES_MAX)) ||
        paseto_bad(msg, msg_len) || paseto_bad(key, key_len))
        return CIPHERBIRD_PASETO_ERR_ARGUMENT;
    if (crypto_generichash(out, out_len, msg_len ? msg : nullptr, msg_len,
                           key_len ? key : nullptr, key_len) != 0) {
        sodium_memzero(out, out_len);
        return CIPHERBIRD_PASETO_ERR_INTERNAL;
    }
    return CIPHERBIRD_PASETO_OK;
} catch (...) { return CIPHERBIRD_PASETO_ERR_INTERNAL; }

#if defined(CIPHERBIRD_HAS_BLAKE3) && defined(CIPHERBIRD_HAS_NATIVE_COMBINERS) && defined(CIPHERBIRD_PASETO_TEST_NONCE)
CRYPTO_API int cipherbird_cb1_local_encrypt_with_nonce_for_testing(
    uint8_t* out, size_t out_cap, size_t* out_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* msg, size_t msg_len,
    const uint8_t* footer, size_t footer_len,
    const uint8_t* implicit, size_t implicit_len,
    const uint8_t* nonce, size_t nonce_len) try
{
    if (out_len) *out_len = 0;
    if (!out_len || !out || !key || !nonce || paseto_bad(msg, msg_len) ||
        paseto_bad(footer, footer_len) || paseto_bad(implicit, implicit_len))
        return CIPHERBIRD_PASETO_ERR_ARGUMENT;
    size_t n = 0;
    const auto s = crypto::cb1::Local::seal_with_nonce_for_testing(
        paseto_out(out, out_cap), n, paseto_in(key, key_len), paseto_in(msg, msg_len),
        paseto_in(footer, footer_len), paseto_in(implicit, implicit_len),
        paseto_in(nonce, nonce_len));
    *out_len = n;
    return tok_rc(tok::detail::map(s));
} CL_FAIL_PASETO
#endif

CRYPTO_API CryptoBufferResult cipherbird_committing_encrypt(
    const uint8_t* plaintext, size_t pt_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* aad, size_t aad_len) try
{
    auto r = crypto::symmetric::CommittingAead::encrypt(
        sp(plaintext, pt_len), sp(key, key_len),
        aad ? sp(aad, aad_len) : std::span<const uint8_t>{});
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_committing_decrypt(
    const uint8_t* ciphertext, size_t ct_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* aad, size_t aad_len) try
{
    auto r = crypto::symmetric::CommittingAead::decrypt(
        sp(ciphertext, ct_len), sp(key, key_len),
        aad ? sp(aad, aad_len) : std::span<const uint8_t>{});
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
} CL_FAIL_BUFRES



CRYPTO_API CryptoBufferResult cipherbird_aes256gcm_encrypt(
    const uint8_t* plaintext, size_t pt_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* aad, size_t aad_len) try
{
    auto r = crypto::symmetric::Aes256Gcm::encrypt(
        sp(plaintext, pt_len), sp(key, key_len),
        aad ? sp(aad, aad_len) : std::span<const uint8_t>{});
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_aes256gcm_decrypt(
    const uint8_t* ciphertext, size_t ct_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* aad, size_t aad_len) try
{
    auto r = crypto::symmetric::Aes256Gcm::decrypt(
        sp(ciphertext, ct_len), sp(key, key_len),
        aad ? sp(aad, aad_len) : std::span<const uint8_t>{});
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
} CL_FAIL_BUFRES

CRYPTO_API int cipherbird_aes256gcm_available(void) try {
    return crypto::symmetric::Aes256Gcm::is_available() ? 1 : 0;
} CL_FAIL_INT

/* ─── SecretStream ────────────────────────────────────────────────────────── */

CRYPTO_API CryptoStreamEncHandle cipherbird_stream_enc_create(const uint8_t* key) try {
    auto* h = new StreamEncImpl{crypto::symmetric::SecretStream::Encryptor(sp(key, 32))};
    return static_cast<CryptoStreamEncHandle>(h);
} CL_FAIL_PTR

CRYPTO_API CryptoBufferResult cipherbird_stream_enc_header(CryptoStreamEncHandle h) try {
    if (!h) return err_buf("null handle");
    auto* impl = static_cast<StreamEncImpl*>(h);
    return ok_buf(impl->enc.header());
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_stream_enc_push(
    CryptoStreamEncHandle h,
    const uint8_t* plaintext, size_t pt_len, uint8_t tag) try
{
    if (!h) return err_buf("null handle");
    auto* impl = static_cast<StreamEncImpl*>(h);
    auto ct = impl->enc.push(sp(plaintext, pt_len), tag);
    return ok_buf(ct);
} CL_FAIL_BUFRES

CRYPTO_API void cipherbird_stream_enc_free(CryptoStreamEncHandle h) {
    delete static_cast<StreamEncImpl*>(h);
}

CRYPTO_API CryptoStreamDecHandle cipherbird_stream_dec_create(
    const uint8_t* key, const uint8_t* header) try
{
    auto* h = new StreamDecImpl{crypto::symmetric::SecretStream::Decryptor(sp(key, 32), sp(header, 24))};
    return static_cast<CryptoStreamDecHandle>(h);
} CL_FAIL_PTR

CRYPTO_API CryptoBufferResult cipherbird_stream_dec_pull(
    CryptoStreamDecHandle h,
    const uint8_t* ciphertext, size_t ct_len, uint8_t* out_tag) try
{
    if (!h) return err_buf("null handle");
    auto* impl = static_cast<StreamDecImpl*>(h);
    auto r = impl->dec.pull(sp(ciphertext, ct_len));
    if (r.is_err()) return err_buf(r.error().message);
    if (out_tag) *out_tag = r.value().tag;
    return ok_buf(r.value().plaintext);
} CL_FAIL_BUFRES

CRYPTO_API void cipherbird_stream_dec_free(CryptoStreamDecHandle h) {
    delete static_cast<StreamDecImpl*>(h);
}

}
#endif
