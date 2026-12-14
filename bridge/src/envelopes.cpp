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


CRYPTO_API CryptoKeyPair cipherbird_xwing_keygen(void) try {
#ifdef CL_HAVE_V2
    auto r = crypto::pq::XWing::generate_keypair();
    if (r.is_err()) return { null_buf(), null_buf() };
    return { to_cbuf(r.value().public_key), to_cbuf(r.value().secret_key) };
#else
    return { null_buf(), null_buf() };
#endif
} CL_FAIL_KP

CRYPTO_API CryptoKeyPair cipherbird_xwing_keypair_from_seed(const uint8_t* seed, size_t seed_len) try {
#ifdef CL_HAVE_V2
    auto r = crypto::pq::XWing::keypair_from_seed(sp(seed, seed_len));
    if (r.is_err()) return { null_buf(), null_buf() };
    return { to_cbuf(r.value().public_key), to_cbuf(r.value().secret_key) };
#else
    (void)seed; (void)seed_len;
    return { null_buf(), null_buf() };
#endif
} CL_FAIL_KP

CRYPTO_API CryptoKemEncapsResult cipherbird_xwing_encapsulate(
    const uint8_t* public_key, size_t pk_len, char** out_error) try {
#ifdef CL_HAVE_V2
    auto r = crypto::pq::XWing::encapsulate(sp(public_key, pk_len));
    if (r.is_err()) { if (out_error) *out_error = dup_str(r.error().message); return { null_buf(), null_buf() }; }
    if (out_error) *out_error = nullptr;
    return { to_cbuf(r.value().ciphertext), to_cbuf(r.value().shared_secret) };
#else
    (void)public_key; (void)pk_len;
    if (out_error) *out_error = dup_str(kNotInProfile);
    return { null_buf(), null_buf() };
#endif
} CL_FAIL_KEM

CRYPTO_API CryptoBufferResult cipherbird_xwing_decapsulate(
    const uint8_t* ciphertext, size_t ct_len, const uint8_t* secret_key, size_t sk_len) try {
#ifdef CL_HAVE_V2
    auto r = crypto::pq::XWing::decapsulate(sp(ciphertext, ct_len), sp(secret_key, sk_len));
    return r.is_err() ? err_buf(r.error().message) : ok_buf(r.value());
#else
    (void)ciphertext; (void)ct_len; (void)secret_key; (void)sk_len;
    return err_buf(kNotInProfile);
#endif
} CL_FAIL_BUFRES

#ifdef CL_HAVE_V2
static bool hpke_kem_of(int kem, crypto::Hpke::Kem& out) {
    switch (kem) {
        case 0x0020: out = crypto::Hpke::Kem::DhkemX25519; return true;
        case 0x0041: out = crypto::Hpke::Kem::MlKem768; return true;
        case 0x647A: out = crypto::Hpke::Kem::XWing; return true;
        default: return false;
    }
}
#endif

CRYPTO_API int cipherbird_hpke_kem_available(int kem) try {
#ifdef CL_HAVE_V2
    crypto::Hpke::Kem k;
    return hpke_kem_of(kem, k) ? 1 : 0;
#else
    (void)kem;
    return 0;
#endif
} CL_FAIL_INT

CRYPTO_API CryptoKeyPair cipherbird_hpke_keygen_kem(int kem) try {
#ifdef CL_HAVE_V2
    crypto::Hpke::Kem k;
    if (!hpke_kem_of(kem, k)) return { null_buf(), null_buf() };
    auto r = crypto::Hpke::generate_keypair(k);
    if (r.is_err()) return { null_buf(), null_buf() };
    return { to_cbuf(r.value().public_key), to_cbuf(r.value().secret_key) };
#else
    (void)kem;
    return { null_buf(), null_buf() };
#endif
} CL_FAIL_KP

CRYPTO_API CryptoKeyPair cipherbird_hpke_derive_keypair_kem(int kem, const uint8_t* ikm, size_t ikm_len) try {
#ifdef CL_HAVE_V2
    crypto::Hpke::Kem k;
    if (!hpke_kem_of(kem, k)) return { null_buf(), null_buf() };
    auto r = crypto::Hpke::derive_keypair(k, sp(ikm, ikm_len));
    if (r.is_err()) return { null_buf(), null_buf() };
    return { to_cbuf(r.value().public_key), to_cbuf(r.value().secret_key) };
#else
    (void)kem; (void)ikm; (void)ikm_len;
    return { null_buf(), null_buf() };
#endif
} CL_FAIL_KP

CRYPTO_API CryptoHpkeContext cipherbird_hpke_setup_s_kem(
    int kem, int kdf, int aead, int mode,
    const uint8_t* pkR, size_t pkR_len,
    const uint8_t* info, size_t info_len,
    const uint8_t* psk, size_t psk_len,
    const uint8_t* psk_id, size_t psk_id_len,
    const uint8_t* skS, size_t skS_len,
    CryptoBuffer* out_enc, char** out_error) try {
    if (out_enc) *out_enc = CryptoBuffer{ nullptr, 0 };
#ifdef CL_HAVE_V2
    crypto::Hpke::Kem k;
    if (!hpke_kem_of(kem, k)) { if (out_error) *out_error = dup_str("hpke: unknown KEM id"); return nullptr; }
    auto r = k == crypto::Hpke::Kem::DhkemX25519
        ? crypto::Hpke::setup_s(hpke_mode(mode), hpke_kdf(kdf), hpke_aead(aead),
              sp(pkR, pkR_len), sp(info, info_len), sp(psk, psk_len), sp(psk_id, psk_id_len), sp(skS, skS_len))
        : crypto::Hpke::setup_s(k, hpke_mode(mode), hpke_kdf(kdf), hpke_aead(aead),
              sp(pkR, pkR_len), sp(info, info_len), sp(psk, psk_len), sp(psk_id, psk_id_len));
    if (r.is_err()) { if (out_error) *out_error = dup_str(r.error().message); return nullptr; }
    if (out_enc) *out_enc = to_cbuf(r.value().enc);
    if (out_error) *out_error = nullptr;
    return new HpkeCtxImpl{ std::move(r.value().ctx) };
#else
    (void)kem; (void)kdf; (void)aead; (void)mode; (void)pkR; (void)pkR_len; (void)info; (void)info_len;
    (void)psk; (void)psk_len; (void)psk_id; (void)psk_id_len; (void)skS; (void)skS_len;
    if (out_error) *out_error = dup_str(kNotInProfile);
    return nullptr;
#endif
} catch (...) { if (out_error) *out_error = dup_err_cstr("internal error"); return nullptr; }

CRYPTO_API CryptoHpkeContext cipherbird_hpke_setup_r_kem(
    int kem, int kdf, int aead, int mode,
    const uint8_t* enc, size_t enc_len,
    const uint8_t* skR, size_t skR_len,
    const uint8_t* info, size_t info_len,
    const uint8_t* psk, size_t psk_len,
    const uint8_t* psk_id, size_t psk_id_len,
    const uint8_t* pkS, size_t pkS_len,
    char** out_error) try {
#ifdef CL_HAVE_V2
    crypto::Hpke::Kem k;
    if (!hpke_kem_of(kem, k)) { if (out_error) *out_error = dup_str("hpke: unknown KEM id"); return nullptr; }
    auto r = k == crypto::Hpke::Kem::DhkemX25519
        ? crypto::Hpke::setup_r(hpke_mode(mode), hpke_kdf(kdf), hpke_aead(aead), sp(enc, enc_len),
              sp(skR, skR_len), sp(info, info_len), sp(psk, psk_len), sp(psk_id, psk_id_len), sp(pkS, pkS_len))
        : crypto::Hpke::setup_r(k, hpke_mode(mode), hpke_kdf(kdf), hpke_aead(aead), sp(enc, enc_len),
              sp(skR, skR_len), sp(info, info_len), sp(psk, psk_len), sp(psk_id, psk_id_len));
    if (r.is_err()) { if (out_error) *out_error = dup_str(r.error().message); return nullptr; }
    if (out_error) *out_error = nullptr;
    return new HpkeCtxImpl{ std::move(r.value()) };
#else
    (void)kem; (void)kdf; (void)aead; (void)mode; (void)enc; (void)enc_len; (void)skR; (void)skR_len;
    (void)info; (void)info_len; (void)psk; (void)psk_len; (void)psk_id; (void)psk_id_len; (void)pkS; (void)pkS_len;
    if (out_error) *out_error = dup_str(kNotInProfile);
    return nullptr;
#endif
} catch (...) { if (out_error) *out_error = dup_err_cstr("internal error"); return nullptr; }

CRYPTO_API CryptoBufferResult cipherbird_suite2_seal(
    const uint8_t* plaintext, size_t pt_len,
    const uint8_t* recipient_kem_public, size_t rpk_len,
    const uint8_t* signer_sig_secret, size_t ssk_len,
    const uint8_t* aad, size_t aad_len, int suite) try {
#ifdef CL_HAVE_V2
    if (suite < 0 || suite > 0xff) return err_buf("Suite2: bad suite id");
    auto r = crypto::Suite2::seal(sp(plaintext, pt_len), sp(recipient_kem_public, rpk_len),
        sp(signer_sig_secret, ssk_len), opt_aad(aad, aad_len), static_cast<uint8_t>(suite));
    return r.is_err() ? err_buf(r.error().message) : ok_buf(r.value());
#else
    (void)plaintext; (void)pt_len; (void)recipient_kem_public; (void)rpk_len; (void)signer_sig_secret; (void)ssk_len;
    (void)aad; (void)aad_len; (void)suite;
    return err_buf(kNotInProfile);
#endif
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_suite2_open(
    const uint8_t* envelope, size_t env_len,
    const uint8_t* recipient_kem_secret, size_t rsk_len,
    const uint8_t* recipient_kem_public, size_t rpk_len,
    const uint8_t* signer_sig_public, size_t spk_len,
    const uint8_t* aad, size_t aad_len) try {
#ifdef CL_HAVE_V2
    auto r = crypto::Suite2::open(sp(envelope, env_len), sp(recipient_kem_secret, rsk_len),
        sp(recipient_kem_public, rpk_len), sp(signer_sig_public, spk_len), opt_aad(aad, aad_len));
    return r.is_err() ? err_buf(r.error().message) : ok_buf(r.value());
#else
    (void)envelope; (void)env_len; (void)recipient_kem_secret; (void)rsk_len; (void)recipient_kem_public; (void)rpk_len;
    (void)signer_sig_public; (void)spk_len; (void)aad; (void)aad_len;
    return err_buf(kNotInProfile);
#endif
} CL_FAIL_BUFRES

CRYPTO_API int cipherbird_suite2_suite_of(const uint8_t* envelope, size_t env_len) try {
#ifdef CL_HAVE_V2
    auto r = crypto::Suite2::suite_of(sp(envelope, env_len));
    return r.is_err() ? 0 : r.value();
#else
    (void)envelope; (void)env_len;
    return 0;
#endif
} CL_FAIL_INT

#ifdef CL_HAVE_V2
namespace {
struct Session2Impl { crypto::SessionV2::Channel channel; crypto::PublicBuffer handshake; };
crypto::pq::HybridSig::KeyPair sig_pair(const uint8_t* pk, size_t pk_len, const uint8_t* sk, size_t sk_len) {
    return { sbuf(pk, pk_len), sbuf(sk, sk_len) };
}
}
#endif

CRYPTO_API CryptoKeyPair cipherbird_session2_generate_prekey(
    const uint8_t* responder_sig_secret, size_t ssk_len) try {
#ifdef CL_HAVE_V2
    auto r = crypto::SessionV2::generate_prekey(sp(responder_sig_secret, ssk_len));
    if (r.is_err()) return { null_buf(), null_buf() };
    return { to_cbuf(r.value().bundle), to_cbuf(r.value().pair.secret_key) };
#else
    (void)responder_sig_secret; (void)ssk_len;
    return { null_buf(), null_buf() };
#endif
} CL_FAIL_KP

CRYPTO_API CryptoBufferResult cipherbird_session2_verify_prekey(
    const uint8_t* bundle, size_t bundle_len,
    const uint8_t* responder_sig_public, size_t rpk_len) try {
#ifdef CL_HAVE_V2
    auto r = crypto::SessionV2::verify_prekey(sp(bundle, bundle_len), sp(responder_sig_public, rpk_len));
    return r.is_err() ? err_buf(r.error().message) : ok_buf(r.value());
#else
    (void)bundle; (void)bundle_len; (void)responder_sig_public; (void)rpk_len;
    return err_buf(kNotInProfile);
#endif
} CL_FAIL_BUFRES

CRYPTO_API CryptoSession cipherbird_session2_initiate(
    const uint8_t* bundle, size_t bundle_len,
    const uint8_t* responder_sig_public, size_t rpk_len,
    const uint8_t* initiator_sig_public, size_t ipk_len,
    const uint8_t* initiator_sig_secret, size_t isk_len, char** out_error) try {
    if (out_error) *out_error = nullptr;
#ifdef CL_HAVE_V2
    auto id = sig_pair(initiator_sig_public, ipk_len, initiator_sig_secret, isk_len);
    auto r = crypto::SessionV2::initiate(sp(bundle, bundle_len), sp(responder_sig_public, rpk_len), id);
    if (r.is_err()) { if (out_error) *out_error = dup_str(r.error().message); return nullptr; }
    return static_cast<CryptoSession>(new Session2Impl{ std::move(r.value().channel), std::move(r.value().handshake) });
#else
    (void)bundle; (void)bundle_len; (void)responder_sig_public; (void)rpk_len;
    (void)initiator_sig_public; (void)ipk_len; (void)initiator_sig_secret; (void)isk_len;
    if (out_error) *out_error = dup_str(kNotInProfile);
    return nullptr;
#endif
} CL_FAIL_PTR

CRYPTO_API CryptoBufferResult cipherbird_session2_handshake(CryptoSession h) try {
#ifdef CL_HAVE_V2
    auto* impl = static_cast<Session2Impl*>(h);
    if (!impl) return err_buf("session2: null handle");
    return ok_buf(impl->handshake);
#else
    (void)h;
    return err_buf(kNotInProfile);
#endif
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_session2_claimed_initiator(
    const uint8_t* handshake, size_t hs_len) try {
#ifdef CL_HAVE_V2
    auto r = crypto::SessionV2::claimed_initiator(sp(handshake, hs_len));
    return r.is_err() ? err_buf(r.error().message) : ok_buf(r.value());
#else
    (void)handshake; (void)hs_len;
    return err_buf(kNotInProfile);
#endif
} CL_FAIL_BUFRES

CRYPTO_API CryptoSession cipherbird_session2_accept(
    const uint8_t* handshake, size_t hs_len,
    const uint8_t* bundle, size_t bundle_len,
    const uint8_t* prekey_secret, size_t psk_len,
    const uint8_t* responder_sig_public, size_t rpk_len,
    const uint8_t* responder_sig_secret, size_t rsk_len,
    const uint8_t* expected_initiator_sig_public, size_t ipk_len, char** out_error) try {
    if (out_error) *out_error = nullptr;
#ifdef CL_HAVE_V2
    auto pair = crypto::pq::XWing::keypair_from_seed(sp(prekey_secret, psk_len));
    if (pair.is_err()) { if (out_error) *out_error = dup_str(pair.error().message); return nullptr; }
    crypto::SessionV2::Prekey prekey{ std::move(pair.value()), pbuf(bundle, bundle_len) };
    auto id = sig_pair(responder_sig_public, rpk_len, responder_sig_secret, rsk_len);
    auto r = crypto::SessionV2::accept(sp(handshake, hs_len), prekey, id, sp(expected_initiator_sig_public, ipk_len));
    if (r.is_err()) { if (out_error) *out_error = dup_str(r.error().message); return nullptr; }
    return static_cast<CryptoSession>(new Session2Impl{ std::move(r.value()), crypto::PublicBuffer() });
#else
    (void)handshake; (void)hs_len; (void)bundle; (void)bundle_len; (void)prekey_secret; (void)psk_len;
    (void)responder_sig_public; (void)rpk_len; (void)responder_sig_secret; (void)rsk_len;
    (void)expected_initiator_sig_public; (void)ipk_len;
    if (out_error) *out_error = dup_str(kNotInProfile);
    return nullptr;
#endif
} CL_FAIL_PTR

CRYPTO_API CryptoBufferResult cipherbird_session2_encrypt(
    CryptoSession h, const uint8_t* pt, size_t pt_len, const uint8_t* aad, size_t aad_len) try {
#ifdef CL_HAVE_V2
    auto* impl = static_cast<Session2Impl*>(h);
    if (!impl) return err_buf("session2: null handle");
    auto r = impl->channel.encrypt(sp(pt, pt_len), opt_aad(aad, aad_len));
    return r.is_err() ? err_buf(r.error().message) : ok_buf(r.value());
#else
    (void)h; (void)pt; (void)pt_len; (void)aad; (void)aad_len;
    return err_buf(kNotInProfile);
#endif
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_session2_decrypt(
    CryptoSession h, const uint8_t* msg, size_t msg_len, const uint8_t* aad, size_t aad_len) try {
#ifdef CL_HAVE_V2
    auto* impl = static_cast<Session2Impl*>(h);
    if (!impl) return err_buf("session2: null handle");
    auto r = impl->channel.decrypt(sp(msg, msg_len), opt_aad(aad, aad_len));
    return r.is_err() ? err_buf(r.error().message) : ok_buf(r.value());
#else
    (void)h; (void)msg; (void)msg_len; (void)aad; (void)aad_len;
    return err_buf(kNotInProfile);
#endif
} CL_FAIL_BUFRES

CRYPTO_API void cipherbird_session2_free(CryptoSession h) {
#ifdef CL_HAVE_V2
    delete static_cast<Session2Impl*>(h);
#else
    (void)h;
#endif
}

}
