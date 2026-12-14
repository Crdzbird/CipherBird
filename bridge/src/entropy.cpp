/*
 * HMAC-DRBG and the Fortuna pool.
 */
#include "internal.hpp"

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
#include <cipherbird/entropy_drbg.hpp>
#include <cipherbird/entropy_fortuna.hpp>

struct DrbgImpl      { crypto::entropy::HmacDrbg d; };
struct FortunaImpl   { crypto::entropy::FortunaPool p; };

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
        nonce ? sp(nonce, nonce_len) : std::span<const uint8_t>{},
        perso ? sp(perso, perso_len) : std::span<const uint8_t>{});
    if (r.is_err()) { if (out_error) *out_error = dup_str(r.error().message); return nullptr; }
    if (out_error) *out_error = nullptr;
    return static_cast<CryptoDrbgHandle>(new DrbgImpl{ std::move(r.value()) });
} catch (...) { if (out_error) *out_error = dup_err_cstr("internal error"); return nullptr; }

CRYPTO_API CryptoBufferResult cipherbird_drbg_generate(
    CryptoDrbgHandle h, size_t num_bytes, const uint8_t* additional, size_t additional_len) try
{
    if (!h) return err_buf("DRBG: null handle");
    auto r = static_cast<DrbgImpl*>(h)->d.generate(
        num_bytes, additional ? sp(additional, additional_len) : std::span<const uint8_t>{});
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
} CL_FAIL_BUFRES

CRYPTO_API CryptoResult cipherbird_drbg_reseed(
    CryptoDrbgHandle h, const uint8_t* entropy, size_t entropy_len,
    const uint8_t* additional, size_t additional_len) try
{
    if (!h) return { 0, dup_str("DRBG: null handle") };
    auto r = static_cast<DrbgImpl*>(h)->d.reseed(
        entropy ? sp(entropy, entropy_len) : std::span<const uint8_t>{},
        additional ? sp(additional, additional_len) : std::span<const uint8_t>{});
    if (r.is_err()) return { 0, dup_str(r.error().message) };
    return { 1, nullptr };
} CL_FAIL_RESULT

CRYPTO_API void cipherbird_drbg_free(CryptoDrbgHandle h) {
    delete static_cast<DrbgImpl*>(h);
}

CRYPTO_API CryptoFortunaHandle cipherbird_fortuna_new(void) try {
    return static_cast<CryptoFortunaHandle>(new FortunaImpl{});
} CL_FAIL_PTR

CRYPTO_API void cipherbird_fortuna_add_entropy(
    CryptoFortunaHandle h, uint8_t source_id, const uint8_t* data, size_t len) try {
    if (!h) return;
    static_cast<FortunaImpl*>(h)->p.add_entropy(source_id, sp(data, len));
} CL_FAIL_VOID

CRYPTO_API CryptoBufferResult cipherbird_fortuna_generate(
    CryptoFortunaHandle h, size_t num_bytes) try
{
    if (!h) return err_buf("Fortuna: null handle");
    auto r = static_cast<FortunaImpl*>(h)->p.generate(num_bytes);
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
} CL_FAIL_BUFRES

CRYPTO_API void cipherbird_fortuna_reseed(CryptoFortunaHandle h) {
    if (h) static_cast<FortunaImpl*>(h)->p.reseed_now();
}

CRYPTO_API uint64_t cipherbird_fortuna_reseed_count(CryptoFortunaHandle h) {
    return h ? static_cast<FortunaImpl*>(h)->p.reseed_count() : 0;
}

CRYPTO_API void cipherbird_fortuna_free(CryptoFortunaHandle h) {
    delete static_cast<FortunaImpl*>(h);
}

#endif /* CIPHERBIRD_HAS_SODIUM_CRYPTO */

}
#endif
