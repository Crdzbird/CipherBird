/*
 * Standards-track KEMs and the v2 envelopes (M4, M5, M6).
 */
#include "internal.hpp"

#if defined(CIPHERBIRD_HAS_SODIUM_CRYPTO) && defined(CIPHERBIRD_HAS_PQ) && defined(CIPHERBIRD_HAS_OPENSSL)
#include <cipherbird/xwing.hpp>
#include <cipherbird/hybrid_sig.hpp>
#include <cipherbird/suite_v2.hpp>
#include <cipherbird/session_v2.hpp>
#include "hpke_helpers.hpp"
#endif

extern "C" {

#if defined(CIPHERBIRD_HAS_SODIUM_CRYPTO) && defined(CIPHERBIRD_HAS_PQ) && defined(CIPHERBIRD_HAS_OPENSSL)
#define CL_HAVE_V2 1
#endif


CRYPTO_API CryptoStatus cipherbird_xwing_keygen(CryptoKeyPair* out) try {
    CL_OUT(out);
#ifdef CL_HAVE_V2
    auto r = crypto::pq::XWing::generate_keypair();
    return put_keypair(out, r);
#else
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_xwing_keypair_from_seed(const uint8_t* seed, size_t seed_len, CryptoKeyPair* out) try {
    CL_OUT(out);
#ifdef CL_HAVE_V2
    auto r = crypto::pq::XWing::keypair_from_seed(sp(seed, seed_len));
    return put_keypair(out, r);
#else
    (void)seed; (void)seed_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_xwing_encapsulate(
    const uint8_t* public_key, size_t pk_len,
    CryptoKemEncapsResult* out) try {
    CL_OUT(out);
#ifdef CL_HAVE_V2
    auto r = crypto::pq::XWing::encapsulate(sp(public_key, pk_len));
    return put_encaps(out, r);
#else
    (void)public_key; (void)pk_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_xwing_decapsulate(
    const uint8_t* ciphertext, size_t ct_len, const uint8_t* secret_key, size_t sk_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CL_HAVE_V2
    auto r = crypto::pq::XWing::decapsulate(sp(ciphertext, ct_len), sp(secret_key, sk_len));
    return put_result(out, r);
#else
    (void)ciphertext; (void)ct_len; (void)secret_key; (void)sk_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

#ifdef CL_HAVE_V2
static bool hpke_kem_of(int kem, crypto::Hpke::Kem& out) {
    switch (kem) {
        case CIPHERBIRD_HPKE_KEM_X25519: out = crypto::Hpke::Kem::DhkemX25519; return true;
        case CIPHERBIRD_HPKE_KEM_ML_KEM_768: out = crypto::Hpke::Kem::MlKem768; return true;
        case CIPHERBIRD_HPKE_KEM_XWING: out = crypto::Hpke::Kem::XWing; return true;
        default: return false;
    }
}
#endif

CRYPTO_API int cipherbird_hpke_kem_available(int kem) {
#ifdef CL_HAVE_V2
    crypto::Hpke::Kem k;
    return hpke_kem_of(kem, k) ? 1 : 0;
#else
    (void)kem;
    return 0;
#endif
}

CRYPTO_API CryptoStatus cipherbird_hpke_keygen_kem(int kem, CryptoKeyPair* out) try {
    CL_OUT(out);
#ifdef CL_HAVE_V2
    crypto::Hpke::Kem k;
    if (!hpke_kem_of(kem, k)) return fail(CIPHERBIRD_E_ARGUMENT, "hpke: unknown KEM id");
    auto r = crypto::Hpke::generate_keypair(k);
    return put_keypair(out, r);
#else
    (void)kem;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_hpke_derive_keypair_kem(int kem, const uint8_t* ikm, size_t ikm_len, CryptoKeyPair* out) try {
    CL_OUT(out);
#ifdef CL_HAVE_V2
    crypto::Hpke::Kem k;
    if (!hpke_kem_of(kem, k)) return fail(CIPHERBIRD_E_ARGUMENT, "hpke: unknown KEM id");
    auto r = crypto::Hpke::derive_keypair(k, sp(ikm, ikm_len));
    return put_keypair(out, r);
#else
    (void)kem; (void)ikm; (void)ikm_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_hpke_setup_s_kem(
    int kem, int kdf, int aead, int mode,
    const uint8_t* pkR, size_t pkR_len,
    const uint8_t* info, size_t info_len,
    const uint8_t* psk, size_t psk_len,
    const uint8_t* psk_id, size_t psk_id_len,
    const uint8_t* skS, size_t skS_len,
    CryptoBuffer* out_enc,
    CryptoHpkeContext* out) try {
    CL_OUT(out_enc);
    CL_OUT(out);
#ifdef CL_HAVE_V2
    crypto::Hpke::Kem k;
    if (!hpke_kem_of(kem, k)) return fail(CIPHERBIRD_E_ARGUMENT, "hpke: unknown KEM id");
    auto r = k == crypto::Hpke::Kem::DhkemX25519
        ? crypto::Hpke::setup_s(hpke_mode(mode), hpke_kdf(kdf), hpke_aead(aead),
              sp(pkR, pkR_len), sp(info, info_len), sp(psk, psk_len), sp(psk_id, psk_id_len), sp(skS, skS_len))
        : crypto::Hpke::setup_s(k, hpke_mode(mode), hpke_kdf(kdf), hpke_aead(aead),
              sp(pkR, pkR_len), sp(info, info_len), sp(psk, psk_len), sp(psk_id, psk_id_len));
    if (r.is_err()) return fail_from(r.error().message);
    std::unique_ptr<cipherbird_hpke_context_s> ctx(new cipherbird_hpke_context_s{ std::move(r.value().ctx) });
    *out_enc = to_cbuf(r.value().enc);
    *out = ctx.release();
    return succeed();
#else
    (void)kem; (void)kdf; (void)aead; (void)mode; (void)pkR; (void)pkR_len; (void)info; (void)info_len;
    (void)psk; (void)psk_len; (void)psk_id; (void)psk_id_len; (void)skS; (void)skS_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_hpke_setup_r_kem(
    int kem, int kdf, int aead, int mode,
    const uint8_t* enc, size_t enc_len,
    const uint8_t* skR, size_t skR_len,
    const uint8_t* info, size_t info_len,
    const uint8_t* psk, size_t psk_len,
    const uint8_t* psk_id, size_t psk_id_len,
    const uint8_t* pkS, size_t pkS_len,
    CryptoHpkeContext* out) try {
    CL_OUT(out);
#ifdef CL_HAVE_V2
    crypto::Hpke::Kem k;
    if (!hpke_kem_of(kem, k)) return fail(CIPHERBIRD_E_ARGUMENT, "hpke: unknown KEM id");
    auto r = k == crypto::Hpke::Kem::DhkemX25519
        ? crypto::Hpke::setup_r(hpke_mode(mode), hpke_kdf(kdf), hpke_aead(aead), sp(enc, enc_len),
              sp(skR, skR_len), sp(info, info_len), sp(psk, psk_len), sp(psk_id, psk_id_len), sp(pkS, pkS_len))
        : crypto::Hpke::setup_r(k, hpke_mode(mode), hpke_kdf(kdf), hpke_aead(aead), sp(enc, enc_len),
              sp(skR, skR_len), sp(info, info_len), sp(psk, psk_len), sp(psk_id, psk_id_len));
    if (r.is_err()) return fail_from(r.error().message);
    *out = new cipherbird_hpke_context_s{ std::move(r.value()) };
    return succeed();
#else
    (void)kem; (void)kdf; (void)aead; (void)mode; (void)enc; (void)enc_len; (void)skR; (void)skR_len;
    (void)info; (void)info_len; (void)psk; (void)psk_len; (void)psk_id; (void)psk_id_len; (void)pkS; (void)pkS_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_suite2_seal(
    const uint8_t* plaintext, size_t pt_len,
    const uint8_t* recipient_kem_public, size_t rpk_len,
    const uint8_t* signer_sig_secret, size_t ssk_len,
    const uint8_t* aad, size_t aad_len, int suite,
    CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CL_HAVE_V2
    if (suite < 0 || suite > 0xff) return fail(CIPHERBIRD_E_ARGUMENT, "Suite2: bad suite id");
    auto r = crypto::Suite2::seal(sp(plaintext, pt_len), sp(recipient_kem_public, rpk_len),
        sp(signer_sig_secret, ssk_len), opt_sp(aad, aad_len), static_cast<uint8_t>(suite));
    return put_result(out, r);
#else
    (void)plaintext; (void)pt_len; (void)recipient_kem_public; (void)rpk_len; (void)signer_sig_secret; (void)ssk_len;
    (void)aad; (void)aad_len; (void)suite;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_suite2_open(
    const uint8_t* envelope, size_t env_len,
    const uint8_t* recipient_kem_secret, size_t rsk_len,
    const uint8_t* recipient_kem_public, size_t rpk_len,
    const uint8_t* signer_sig_public, size_t spk_len,
    const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CL_HAVE_V2
    auto r = crypto::Suite2::open(sp(envelope, env_len), sp(recipient_kem_secret, rsk_len),
        sp(recipient_kem_public, rpk_len), sp(signer_sig_public, spk_len), opt_sp(aad, aad_len));
    return put_result(out, r);
#else
    (void)envelope; (void)env_len; (void)recipient_kem_secret; (void)rsk_len; (void)recipient_kem_public; (void)rpk_len;
    (void)signer_sig_public; (void)spk_len; (void)aad; (void)aad_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_suite2_suite_of(const uint8_t* envelope, size_t env_len, int* out_suite) try {
    CL_OUT(out_suite);
#ifdef CL_HAVE_V2
    auto r = crypto::Suite2::suite_of(sp(envelope, env_len));
    if (r.is_err()) return fail(CIPHERBIRD_E_FORMAT, r.error().message);
    *out_suite = r.value();
    return succeed();
#else
    (void)envelope; (void)env_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

#ifdef CL_HAVE_V2
struct cipherbird_session2_s { crypto::SessionV2::Channel channel; crypto::PublicBuffer handshake; };
namespace {
crypto::pq::HybridSig::KeyPair sig_pair(const uint8_t* pk, size_t pk_len, const uint8_t* sk, size_t sk_len) {
    return { sbuf(pk, pk_len), sbuf(sk, sk_len) };
}
}
#endif

CRYPTO_API CryptoStatus cipherbird_session2_generate_prekey(
    const uint8_t* responder_sig_secret, size_t ssk_len,
    CryptoKeyPair* out) try {
    CL_OUT(out);
#ifdef CL_HAVE_V2
    auto r = crypto::SessionV2::generate_prekey(sp(responder_sig_secret, ssk_len));
    if (r.is_err()) return fail_from(r.error().message);
    return put_all(out, r.value().bundle, r.value().pair.secret_key);
#else
    (void)responder_sig_secret; (void)ssk_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_session2_verify_prekey(
    const uint8_t* bundle, size_t bundle_len,
    const uint8_t* responder_sig_public, size_t rpk_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CL_HAVE_V2
    auto r = crypto::SessionV2::verify_prekey(sp(bundle, bundle_len), sp(responder_sig_public, rpk_len));
    return put_result(out, r);
#else
    (void)bundle; (void)bundle_len; (void)responder_sig_public; (void)rpk_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_session2_initiate(
    const uint8_t* bundle, size_t bundle_len,
    const uint8_t* responder_sig_public, size_t rpk_len,
    const uint8_t* initiator_sig_public, size_t ipk_len,
    const uint8_t* initiator_sig_secret, size_t isk_len,
    CryptoSession2* out) try {
    CL_OUT(out);
#ifdef CL_HAVE_V2
    auto id = sig_pair(initiator_sig_public, ipk_len, initiator_sig_secret, isk_len);
    auto r = crypto::SessionV2::initiate(sp(bundle, bundle_len), sp(responder_sig_public, rpk_len), id);
    if (r.is_err()) return fail_from(r.error().message);
    *out = new cipherbird_session2_s{ std::move(r.value().channel), std::move(r.value().handshake) };
    return succeed();
#else
    (void)bundle; (void)bundle_len; (void)responder_sig_public; (void)rpk_len;
    (void)initiator_sig_public; (void)ipk_len; (void)initiator_sig_secret; (void)isk_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_session2_handshake(CryptoSession2 h, CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CL_HAVE_V2
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "session2: null handle");
    return put(out, h->handshake);
#else
    (void)h;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_session2_claimed_initiator(
    const uint8_t* handshake, size_t hs_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CL_HAVE_V2
    auto r = crypto::SessionV2::claimed_initiator(sp(handshake, hs_len));
    return put_result(out, r);
#else
    (void)handshake; (void)hs_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_session2_accept(
    const uint8_t* handshake, size_t hs_len,
    const uint8_t* bundle, size_t bundle_len,
    const uint8_t* prekey_secret, size_t psk_len,
    const uint8_t* responder_sig_public, size_t rpk_len,
    const uint8_t* responder_sig_secret, size_t rsk_len,
    const uint8_t* expected_initiator_sig_public, size_t ipk_len,
    CryptoSession2* out) try {
    CL_OUT(out);
#ifdef CL_HAVE_V2
    auto pair = crypto::pq::XWing::keypair_from_seed(sp(prekey_secret, psk_len));
    if (pair.is_err()) return fail_from(pair.error().message);
    crypto::SessionV2::Prekey prekey{ std::move(pair.value()), pbuf(bundle, bundle_len) };
    auto id = sig_pair(responder_sig_public, rpk_len, responder_sig_secret, rsk_len);
    auto r = crypto::SessionV2::accept(sp(handshake, hs_len), prekey, id, sp(expected_initiator_sig_public, ipk_len));
    if (r.is_err()) return fail_from(r.error().message);
    *out = new cipherbird_session2_s{ std::move(r.value()), crypto::PublicBuffer() };
    return succeed();
#else
    (void)handshake; (void)hs_len; (void)bundle; (void)bundle_len; (void)prekey_secret; (void)psk_len;
    (void)responder_sig_public; (void)rpk_len; (void)responder_sig_secret; (void)rsk_len;
    (void)expected_initiator_sig_public; (void)ipk_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_session2_encrypt(
    CryptoSession2 h, const uint8_t* pt, size_t pt_len, const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CL_HAVE_V2
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "session2: null handle");
    auto r = h->channel.encrypt(sp(pt, pt_len), opt_sp(aad, aad_len));
    return put_result(out, r);
#else
    (void)h; (void)pt; (void)pt_len; (void)aad; (void)aad_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_session2_decrypt(
    CryptoSession2 h, const uint8_t* msg, size_t msg_len, const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CL_HAVE_V2
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "session2: null handle");
    auto r = h->channel.decrypt(sp(msg, msg_len), opt_sp(aad, aad_len));
    return put_result(out, r);
#else
    (void)h; (void)msg; (void)msg_len; (void)aad; (void)aad_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API void cipherbird_session2_free(CryptoSession2 h) {
#ifdef CL_HAVE_V2
    delete h;
#else
    (void)h;
#endif
}

}
