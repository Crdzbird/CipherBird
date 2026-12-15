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

inline std::span<const uint8_t> paseto_in(const uint8_t* p, size_t n) noexcept {
    return n ? std::span<const uint8_t>(p, n) : std::span<const uint8_t>{};
}

inline std::span<uint8_t> paseto_out(uint8_t* p, size_t n) noexcept {
    return n ? std::span<uint8_t>(p, n) : std::span<uint8_t>{};
}
#endif

inline bool paseto_bad(const void* p, size_t n) noexcept { return p == nullptr && n != 0; }
}

struct cipherbird_stream_enc_s { crypto::symmetric::SecretStream::Encryptor enc; };
struct cipherbird_stream_dec_s { crypto::symmetric::SecretStream::Decryptor dec; };

extern "C" {

CRYPTO_API CryptoStatus cipherbird_sym_keygen(CryptoBuffer* out) try {
    CL_OUT(out);
    return put(out, crypto::symmetric::XChaCha20Poly1305::generate_key());
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_xchacha20_encrypt(
    const uint8_t* plaintext, size_t pt_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::symmetric::XChaCha20Poly1305::encrypt(
        sp(plaintext, pt_len), sp(key, key_len),
        opt_sp(aad, aad_len));
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_xchacha20_decrypt(
    const uint8_t* ciphertext, size_t ct_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::symmetric::XChaCha20Poly1305::decrypt(
        sp(ciphertext, ct_len), sp(key, key_len),
        opt_sp(aad, aad_len));
    return put_result(out, r);
} CL_STATUS

#ifdef CIPHERBIRD_PASETO_TEST_NONCE
CRYPTO_API CryptoStatus cipherbird_paseto_v4_local_encrypt_with_nonce_for_testing(
    uint8_t* out, size_t out_cap, size_t* out_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* msg, size_t msg_len,
    const uint8_t* footer, size_t footer_len,
    const uint8_t* implicit, size_t implicit_len,
    const uint8_t* nonce, size_t nonce_len) try {
    CL_OUT(out_len);
    if (!key || !nonce || paseto_bad(msg, msg_len) ||
        paseto_bad(footer, footer_len) || paseto_bad(implicit, implicit_len))
        return tok_rc(tok::Status::argument);
    const size_t need = PasetoV4::token_len(msg_len, footer_len);
    if (need != 0 && out_cap < need) {
        *out_len = need;
        return fail(CIPHERBIRD_E_BUFFER, "token: out_cap is too small");
    }
    if (!out) return tok_rc(tok::Status::argument);
    size_t n = 0;
    const auto s = PasetoV4::seal_with_nonce_for_testing(
        paseto_out(out, out_cap), n, paseto_in(key, key_len), paseto_in(msg, msg_len),
        paseto_in(footer, footer_len), paseto_in(implicit, implicit_len),
        paseto_in(nonce, nonce_len));
    if (s != PasetoV4::Status::ok) return tok_rc(tok::detail::map(s));
    *out_len = n;
    return succeed();
} CL_STATUS
#endif

CRYPTO_API CryptoStatus cipherbird_blake2b_keyed_into(uint8_t* out, size_t out_len,
                                            const uint8_t* msg, size_t msg_len,
                                            const uint8_t* key, size_t key_len) try {
    using B = crypto::hash::Blake2b;
    if (!out || out_len < B::OUT_BYTES_MIN || out_len > B::OUT_BYTES_MAX ||
        (key_len != 0 && (key_len < B::KEY_BYTES_MIN || key_len > B::KEY_BYTES_MAX)) ||
        paseto_bad(msg, msg_len) || paseto_bad(key, key_len))
        return fail(CIPHERBIRD_E_ARGUMENT, "Blake2b: invalid output length, key length or NULL input");
    if (crypto_generichash(out, out_len, msg_len ? msg : nullptr, msg_len,
                           key_len ? key : nullptr, key_len) != 0) {
        sodium_memzero(out, out_len);
        return fail(CIPHERBIRD_E_INTERNAL, "Blake2b: hashing failed");
    }
    return succeed();
} catch (...) { return fail(CIPHERBIRD_E_INTERNAL, "internal error"); }

#if defined(CIPHERBIRD_HAS_BLAKE3) && defined(CIPHERBIRD_HAS_NATIVE_COMBINERS) && defined(CIPHERBIRD_PASETO_TEST_NONCE)
CRYPTO_API CryptoStatus cipherbird_cb1_local_encrypt_with_nonce_for_testing(
    uint8_t* out, size_t out_cap, size_t* out_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* msg, size_t msg_len,
    const uint8_t* footer, size_t footer_len,
    const uint8_t* implicit, size_t implicit_len,
    const uint8_t* nonce, size_t nonce_len) try {
    CL_OUT(out_len);
    if (!key || !nonce || paseto_bad(msg, msg_len) ||
        paseto_bad(footer, footer_len) || paseto_bad(implicit, implicit_len))
        return tok_rc(tok::Status::argument);
    const size_t need = crypto::cb1::Local::token_len(msg_len, footer_len);
    if (need != 0 && out_cap < need) {
        *out_len = need;
        return fail(CIPHERBIRD_E_BUFFER, "token: out_cap is too small");
    }
    if (!out) return tok_rc(tok::Status::argument);
    size_t n = 0;
    const auto s = crypto::cb1::Local::seal_with_nonce_for_testing(
        paseto_out(out, out_cap), n, paseto_in(key, key_len), paseto_in(msg, msg_len),
        paseto_in(footer, footer_len), paseto_in(implicit, implicit_len),
        paseto_in(nonce, nonce_len));
    if (s != crypto::cb1::Status::ok) return tok_rc(tok::detail::map(s));
    *out_len = n;
    return succeed();
} CL_STATUS
#endif

CRYPTO_API CryptoStatus cipherbird_committing_encrypt(
    const uint8_t* plaintext, size_t pt_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::symmetric::CommittingAead::encrypt(
        sp(plaintext, pt_len), sp(key, key_len),
        opt_sp(aad, aad_len));
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_committing_decrypt(
    const uint8_t* ciphertext, size_t ct_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::symmetric::CommittingAead::decrypt(
        sp(ciphertext, ct_len), sp(key, key_len),
        opt_sp(aad, aad_len));
    return put_result(out, r);
} CL_STATUS



CRYPTO_API CryptoStatus cipherbird_aes256gcm_encrypt(
    const uint8_t* plaintext, size_t pt_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::symmetric::Aes256Gcm::encrypt(
        sp(plaintext, pt_len), sp(key, key_len),
        opt_sp(aad, aad_len));
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_aes256gcm_decrypt(
    const uint8_t* ciphertext, size_t ct_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::symmetric::Aes256Gcm::decrypt(
        sp(ciphertext, ct_len), sp(key, key_len),
        opt_sp(aad, aad_len));
    return put_result(out, r);
} CL_STATUS

CRYPTO_API int cipherbird_aes256gcm_available(void) try {
    return crypto::symmetric::Aes256Gcm::is_available() ? 1 : 0;
} catch (...) { return 0; }

/* SecretStream */
CRYPTO_API CryptoStatus cipherbird_stream_enc_create(const uint8_t* key, CryptoStreamEncHandle* out) try {
    CL_OUT(out);
    *out = new cipherbird_stream_enc_s{crypto::symmetric::SecretStream::Encryptor(sp(key, 32))};
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_stream_enc_header(CryptoStreamEncHandle h, CryptoBuffer* out) try {
    CL_OUT(out);
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "null handle");
    return put(out, h->enc.header());
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_stream_enc_push(
    CryptoStreamEncHandle h,
    const uint8_t* plaintext, size_t pt_len, uint8_t tag,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "null handle");
    auto ct = h->enc.push(sp(plaintext, pt_len), tag);
    return put(out, ct);
} CL_STATUS

CRYPTO_API void cipherbird_stream_enc_free(CryptoStreamEncHandle h) {
    delete h;
}

CRYPTO_API CryptoStatus cipherbird_stream_dec_create(
    const uint8_t* key, const uint8_t* header,
    CryptoStreamDecHandle* out) try {
    CL_OUT(out);
    *out = new cipherbird_stream_dec_s{crypto::symmetric::SecretStream::Decryptor(sp(key, 32), sp(header, 24))};
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_stream_dec_pull(
    CryptoStreamDecHandle h,
    const uint8_t* ciphertext, size_t ct_len, uint8_t* out_tag,
    CryptoBuffer* out) try {
    CL_OUT(out_tag);
    CL_OUT(out);
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "null handle");
    auto r = h->dec.pull(sp(ciphertext, ct_len));
    if (r.is_err()) return fail_from(r.error().message);
    const CryptoStatus st = put(out, r.value().plaintext);
    *out_tag = r.value().tag;
    return st;
} CL_STATUS

CRYPTO_API void cipherbird_stream_dec_free(CryptoStreamDecHandle h) {
    delete h;
}

}
#endif
