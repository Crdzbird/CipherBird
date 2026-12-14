/*
 * HMAC-DRBG and the Fortuna pool.
 */
#include "internal.hpp"

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
#include <cipherbird/entropy_drbg.hpp>
#include <cipherbird/entropy_fortuna.hpp>

struct cipherbird_drbg_s { crypto::entropy::HmacDrbg d; };
struct cipherbird_fortuna_s { crypto::entropy::FortunaPool p; };

extern "C" {

/* HMAC-DRBG and Fortuna are in every profile that has libsodium (bank
 * included, see docs/AUDIT_SCOPE.md), not only where steganography is. */
#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO

CRYPTO_API CryptoDrbgHandle cipherbird_drbg_instantiate(
    const uint8_t* entropy, size_t entropy_len,
    const uint8_t* nonce, size_t nonce_len,
    const uint8_t* perso, size_t perso_len, char** out_error) try
{
    auto r = crypto::entropy::HmacDrbg::instantiate(
        sp(entropy, entropy_len),
        opt_sp(nonce, nonce_len),
        opt_sp(perso, perso_len));
    if (r.is_err()) { set_error(out_error, r.error().message); return nullptr; }
    clear_error(out_error);
    return new cipherbird_drbg_s{ std::move(r.value()) };
} catch (...) { if (out_error) *out_error = dup_err_cstr("internal error"); return nullptr; }

CRYPTO_API CryptoBufferResult cipherbird_drbg_generate(
    CryptoDrbgHandle h, size_t num_bytes, const uint8_t* additional, size_t additional_len) try
{
    if (!h) return err_buf("DRBG: null handle");
    auto r = h->d.generate(
        num_bytes, opt_sp(additional, additional_len));
    return buf_result(r);
} CL_FAIL_BUFRES

CRYPTO_API CryptoResult cipherbird_drbg_reseed(
    CryptoDrbgHandle h, const uint8_t* entropy, size_t entropy_len,
    const uint8_t* additional, size_t additional_len) try
{
    if (!h) return { 0, dup_str("DRBG: null handle") };
    auto r = h->d.reseed(
        opt_sp(entropy, entropy_len),
        opt_sp(additional, additional_len));
    return status_result(r);
} CL_FAIL_RESULT

CRYPTO_API void cipherbird_drbg_free(CryptoDrbgHandle h) {
    delete h;
}

CRYPTO_API CryptoFortunaHandle cipherbird_fortuna_new(void) try {
    return new cipherbird_fortuna_s{};
} CL_FAIL_PTR

CRYPTO_API void cipherbird_fortuna_add_entropy(
    CryptoFortunaHandle h, uint8_t source_id, const uint8_t* data, size_t len) try {
    if (!h) return;
    h->p.add_entropy(source_id, sp(data, len));
} CL_FAIL_VOID

CRYPTO_API CryptoBufferResult cipherbird_fortuna_generate(
    CryptoFortunaHandle h, size_t num_bytes) try
{
    if (!h) return err_buf("Fortuna: null handle");
    auto r = h->p.generate(num_bytes);
    return buf_result(r);
} CL_FAIL_BUFRES

CRYPTO_API void cipherbird_fortuna_reseed(CryptoFortunaHandle h) {
    if (h) h->p.reseed_now();
}

CRYPTO_API uint64_t cipherbird_fortuna_reseed_count(CryptoFortunaHandle h) {
    return h ? h->p.reseed_count() : 0;
}

CRYPTO_API void cipherbird_fortuna_free(CryptoFortunaHandle h) {
    delete h;
}

#endif /* CIPHERBIRD_HAS_SODIUM_CRYPTO */

}
#endif
