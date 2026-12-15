/*
 * HPKE: hybrid public key encryption (RFC 9180).
 */
#include "internal.hpp"

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
#include <cipherbird/hpke.hpp>
#include "hpke_helpers.hpp"

extern "C" {



CRYPTO_API CryptoStatus cipherbird_hpke_keygen(CryptoKeyPair* out) try {
    CL_OUT(out);
    auto kp = crypto::Hpke::generate_keypair();
    return put_all(out, kp.public_key, kp.secret_key);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_hpke_derive_keypair(const uint8_t* ikm, size_t ikm_len, CryptoKeyPair* out) try {
    CL_OUT(out);
    auto r = crypto::Hpke::derive_keypair(sp(ikm, ikm_len));
    return put_keypair(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_hpke_setup_s(
    int kdf, int aead, int mode,
    const uint8_t* pkR, size_t pkR_len,
    const uint8_t* info, size_t info_len,
    const uint8_t* psk, size_t psk_len,
    const uint8_t* psk_id, size_t psk_id_len,
    const uint8_t* skS, size_t skS_len,
    CryptoBuffer* out_enc,
    CryptoHpkeContext* out) try {
    CL_OUT(out_enc);
    CL_OUT(out);
    auto r = crypto::Hpke::setup_s(
        hpke_mode(mode), hpke_kdf(kdf), hpke_aead(aead),
        sp(pkR, pkR_len), sp(info, info_len),
        sp(psk, psk_len), sp(psk_id, psk_id_len), sp(skS, skS_len));
    if (r.is_err()) return fail_from(r.error().message);
    std::unique_ptr<cipherbird_hpke_context_s> ctx(new cipherbird_hpke_context_s{ std::move(r.value().ctx) });
    *out_enc = to_cbuf(r.value().enc);
    *out = ctx.release();
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_hpke_setup_r(
    int kdf, int aead, int mode,
    const uint8_t* enc, size_t enc_len,
    const uint8_t* skR, size_t skR_len,
    const uint8_t* info, size_t info_len,
    const uint8_t* psk, size_t psk_len,
    const uint8_t* psk_id, size_t psk_id_len,
    const uint8_t* pkS, size_t pkS_len,
    CryptoHpkeContext* out) try {
    CL_OUT(out);
    auto r = crypto::Hpke::setup_r(
        hpke_mode(mode), hpke_kdf(kdf), hpke_aead(aead),
        sp(enc, enc_len), sp(skR, skR_len), sp(info, info_len),
        sp(psk, psk_len), sp(psk_id, psk_id_len), sp(pkS, pkS_len));
    if (r.is_err()) return fail_from(r.error().message);
    *out = new cipherbird_hpke_context_s{ std::move(r.value()) };
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_hpke_seal(
    CryptoHpkeContext h, const uint8_t* aad, size_t aad_len, const uint8_t* pt, size_t pt_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "HPKE: null context");
    auto r = h->ctx.seal(sp(aad, aad_len), sp(pt, pt_len));
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_hpke_open(
    CryptoHpkeContext h, const uint8_t* aad, size_t aad_len, const uint8_t* ct, size_t ct_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "HPKE: null context");
    auto r = h->ctx.open(sp(aad, aad_len), sp(ct, ct_len));
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_hpke_export(
    CryptoHpkeContext h, const uint8_t* exporter_context, size_t ctx_len, size_t length,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "HPKE: null context");
    auto r = h->ctx.export_secret(sp(exporter_context, ctx_len), length);
    return put_result(out, r);
} CL_STATUS

CRYPTO_API void cipherbird_hpke_context_free(CryptoHpkeContext h) {
    delete h;
}

}
#endif
