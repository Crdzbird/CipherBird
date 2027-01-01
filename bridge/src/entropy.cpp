/*
 * HMAC-DRBG and the Fortuna pool.
 */
#include "internal.hpp"

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
#include <cipherbird/entropy_drbg.hpp>
#include <cipherbird/entropy_fortuna.hpp>
#include <cipherbird/entropy_true.hpp>

struct cipherbird_drbg_s { crypto::entropy::HmacDrbg d; };
struct cipherbird_fortuna_s { crypto::entropy::FortunaPool p; };

extern "C" {

/* HMAC-DRBG and Fortuna are in every profile that has libsodium (bank
 * included, see docs/AUDIT_SCOPE.md), not only where steganography is. */
#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO

CRYPTO_API CryptoStatus cipherbird_drbg_instantiate(
    const uint8_t* entropy, size_t entropy_len,
    const uint8_t* nonce, size_t nonce_len,
    const uint8_t* perso, size_t perso_len,
    CryptoDrbgHandle* out) try {
    CL_OUT(out);
    auto r = crypto::entropy::HmacDrbg::instantiate(
        sp(entropy, entropy_len),
        opt_sp(nonce, nonce_len),
        opt_sp(perso, perso_len));
    if (r.is_err()) return fail_from(r.error().message);
    *out = new cipherbird_drbg_s{ std::move(r.value()) };
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_drbg_generate(
    CryptoDrbgHandle h, size_t num_bytes, const uint8_t* additional, size_t additional_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!h) return fail_from("DRBG: null handle");
    auto r = h->d.generate(
        num_bytes, opt_sp(additional, additional_len));
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_drbg_reseed(
    CryptoDrbgHandle h, const uint8_t* entropy, size_t entropy_len,
    const uint8_t* additional, size_t additional_len) try {
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "DRBG: null handle");
    auto r = h->d.reseed(
        opt_sp(entropy, entropy_len),
        opt_sp(additional, additional_len));
    return status_of(r);
} CL_STATUS

CRYPTO_API void cipherbird_drbg_free(CryptoDrbgHandle h) {
    delete h;
}

CRYPTO_API CryptoStatus cipherbird_fortuna_new(CryptoFortunaHandle* out) try {
    CL_OUT(out);
    *out = new cipherbird_fortuna_s{};
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_fortuna_add_entropy(
    CryptoFortunaHandle h, uint8_t source_id, const uint8_t* data, size_t len) try {
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "Fortuna: null handle");
    h->p.add_entropy(source_id, sp(data, len));
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_fortuna_generate(
    CryptoFortunaHandle h, size_t num_bytes,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!h) return fail_from("Fortuna: null handle");
    auto r = h->p.generate(num_bytes);
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_fortuna_reseed(CryptoFortunaHandle h) try {
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "Fortuna: null handle");
    h->p.reseed_now();
    return succeed();
} CL_STATUS

CRYPTO_API uint64_t cipherbird_fortuna_reseed_count(CryptoFortunaHandle h) {
    return h ? h->p.reseed_count() : 0;
}

CRYPTO_API void cipherbird_fortuna_free(CryptoFortunaHandle h) {
    delete h;
}

CRYPTO_API int cipherbird_true_random_available(void) {
    return crypto::entropy::JitterSource::supported() ? 1 : 0;
}

CRYPTO_API CryptoStatus cipherbird_true_random_bytes(size_t n, CryptoBuffer* out) try {
    CL_OUT(out);
    if (n == 0 || n > crypto::entropy::TrueRandom::MAX_BYTES_PER_REQUEST)
        return fail(CIPHERBIRD_E_ARGUMENT, "TrueRandom: a request is 1 to 65536 bytes");
    if (!crypto::entropy::JitterSource::supported())
        return fail(CIPHERBIRD_E_UNAVAILABLE,
                    "TrueRandom: this platform has no counter fine enough to measure timing noise");
    auto made = crypto::entropy::TrueRandom::create();
    if (made.is_err()) return fail(CIPHERBIRD_E_FAILED, made.error().message);
    auto r = made.value().generate(n);
    if (r.is_err()) return fail(CIPHERBIRD_E_FAILED, r.error().message);
    return put_result(out, r);
} CL_STATUS

#endif /* CIPHERBIRD_HAS_SODIUM_CRYPTO */

}
#endif
