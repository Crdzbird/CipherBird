/*
 * The FIPS profile (C3).
 */
#include "internal.hpp"

#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
#include <cipherbird/fips/fips.hpp>
#endif

extern "C" {

#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
struct cipherbird_fips_envelope_s { crypto::fips::Envelope env; };
namespace {
bool fips_hash_of(int h, crypto::fips::Hash& out) {
    switch (h) {
        case CIPHERBIRD_FIPS_SHA256: out = crypto::fips::Hash::Sha256; return true;
        case CIPHERBIRD_FIPS_SHA384: out = crypto::fips::Hash::Sha384; return true;
        case CIPHERBIRD_FIPS_SHA512: out = crypto::fips::Hash::Sha512; return true;
        case CIPHERBIRD_FIPS_SHA3_256: out = crypto::fips::Hash::Sha3_256; return true;
        default: return false;
    }
}
}
constexpr const char* kFipsNotReady = "fips: provider not initialised; call cipherbird_fips_init first";
#endif

CRYPTO_API int cipherbird_fips_available(void) {
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    return 1;
#else
    return 0;
#endif
}

CRYPTO_API CryptoStatus cipherbird_fips_init(const char* module_dir, const char* config_file) try {
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    crypto::fips::Provider::Location where;
    if (module_dir) where.module_directory = module_dir;
    if (config_file) where.config_file = config_file;
    return status_of(crypto::fips::Provider::init(where));
#else
    (void)module_dir; (void)config_file;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_fips_status(CryptoFipsStatus* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    auto s = crypto::fips::Provider::status();
    CryptoFipsStatus st{ s.loaded ? 1 : 0, s.self_tests_passed ? 1 : 0, s.approved_mode ? 1 : 0,
        nullptr, nullptr, nullptr, nullptr };
    try {
        st.provider_name = dup_str(s.provider_name);
        st.provider_version = dup_str(s.provider_version);
        st.module_directory = dup_str(s.module_directory);
        st.config_file = dup_str(s.config_file);
    } catch (...) {
        cipherbird_fips_status_free(&st);
        throw;
    }
    *out = st;
    return succeed();
#else
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API void cipherbird_fips_status_free(CryptoFipsStatus* s) {
    if (!s) return;
    std::free(s->provider_name); std::free(s->provider_version);
    std::free(s->module_directory); std::free(s->config_file);
    *s = CryptoFipsStatus{ 0, 0, 0, nullptr, nullptr, nullptr, nullptr };
}

CRYPTO_API CryptoStatus cipherbird_fips_digest(int hash, const uint8_t* data, size_t len, CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    crypto::fips::Hash h;
    if (!fips_hash_of(hash, h)) return fail(CIPHERBIRD_E_ARGUMENT, "fips: unknown hash id");
    auto r = crypto::fips::Digest::compute(h, sp(data, len));
    return put_result(out, r);
#else
    (void)hash; (void)data; (void)len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_fips_hmac(int hash,
    const uint8_t* key, size_t key_len, const uint8_t* data, size_t len,
    CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    crypto::fips::Hash h;
    if (!fips_hash_of(hash, h)) return fail(CIPHERBIRD_E_ARGUMENT, "fips: unknown hash id");
    auto r = crypto::fips::Hmac::compute(h, sp(key, key_len), sp(data, len));
    return put_result(out, r);
#else
    (void)hash; (void)key; (void)key_len; (void)data; (void)len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_fips_hmac_verify(int hash,
    const uint8_t* key, size_t key_len, const uint8_t* data, size_t len, const uint8_t* tag, size_t tag_len) try {
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    crypto::fips::Hash h;
    if (!fips_hash_of(hash, h)) return fail(CIPHERBIRD_E_ARGUMENT, "fips: unknown hash id");
    if (!crypto::fips::Provider::is_ready()) return fail(CIPHERBIRD_E_STATE, kFipsNotReady);
    if (!crypto::fips::Hmac::verify(h, sp(key, key_len), sp(data, len), sp(tag, tag_len)))
        return fail(CIPHERBIRD_E_VERIFY, "fips: HMAC verification failed");
    return succeed();
#else
    (void)hash; (void)key; (void)key_len; (void)data; (void)len; (void)tag; (void)tag_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_fips_hkdf(int hash,
    const uint8_t* ikm, size_t ikm_len, const uint8_t* salt, size_t salt_len,
    const uint8_t* info, size_t info_len, size_t out_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    crypto::fips::Hash h;
    if (!fips_hash_of(hash, h)) return fail(CIPHERBIRD_E_ARGUMENT, "fips: unknown hash id");
    auto r = crypto::fips::Hkdf::derive(h, sp(ikm, ikm_len), sp(salt, salt_len), sp(info, info_len), out_len);
    return put_result(out, r);
#else
    (void)hash; (void)ikm; (void)ikm_len; (void)salt; (void)salt_len; (void)info; (void)info_len; (void)out_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_fips_pbkdf2(int hash,
    const uint8_t* password, size_t password_len, const uint8_t* salt, size_t salt_len,
    unsigned iterations, size_t out_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    crypto::fips::Hash h;
    if (!fips_hash_of(hash, h)) return fail(CIPHERBIRD_E_ARGUMENT, "fips: unknown hash id");
    auto r = crypto::fips::Pbkdf2::derive(h, sp(password, password_len), sp(salt, salt_len), iterations, out_len);
    return put_result(out, r);
#else
    (void)hash; (void)password; (void)password_len; (void)salt; (void)salt_len; (void)iterations; (void)out_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_fips_random(size_t n, CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    auto r = crypto::fips::Random::bytes(n);
    return put_result(out, r);
#else
    (void)n;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_fips_aes_gcm_encrypt(
    const uint8_t* key, size_t key_len, const uint8_t* pt, size_t pt_len, const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    auto r = crypto::fips::Aes256Gcm::encrypt(sp(key, key_len), sp(pt, pt_len), opt_sp(aad, aad_len));
    return put_result(out, r);
#else
    (void)key; (void)key_len; (void)pt; (void)pt_len; (void)aad; (void)aad_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_fips_aes_gcm_decrypt(
    const uint8_t* key, size_t key_len, const uint8_t* wire, size_t wire_len, const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    auto r = crypto::fips::Aes256Gcm::decrypt(sp(key, key_len), sp(wire, wire_len), opt_sp(aad, aad_len));
    return put_result(out, r);
#else
    (void)key; (void)key_len; (void)wire; (void)wire_len; (void)aad; (void)aad_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_fips_p256_keygen(CryptoKeyPair* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    auto r = crypto::fips::P256::generate_keypair();
    if (r.is_err()) return fail_from(r.error().message);
    return put_all(out, r.value().public_key, r.value().private_key);
#else
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_fips_p256_ecdh(
    const uint8_t* private_key, size_t sk_len, const uint8_t* peer_public, size_t pk_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    auto r = crypto::fips::P256::ecdh(sp(private_key, sk_len), sp(peer_public, pk_len));
    return put_result(out, r);
#else
    (void)private_key; (void)sk_len; (void)peer_public; (void)pk_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_fips_p256_sign(
    const uint8_t* private_key, size_t sk_len, const uint8_t* message, size_t msg_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    auto r = crypto::fips::P256::sign(sp(private_key, sk_len), sp(message, msg_len));
    return put_result(out, r);
#else
    (void)private_key; (void)sk_len; (void)message; (void)msg_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_fips_p256_verify(
    const uint8_t* public_key, size_t pk_len, const uint8_t* message, size_t msg_len,
    const uint8_t* signature, size_t sig_len) try {
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    if (!crypto::fips::Provider::is_ready()) return fail(CIPHERBIRD_E_STATE, kFipsNotReady);
    if (!crypto::fips::P256::verify(sp(public_key, pk_len), sp(message, msg_len), sp(signature, sig_len)))
        return fail(CIPHERBIRD_E_VERIFY, "fips: P-256 signature verification failed");
    return succeed();
#else
    (void)public_key; (void)pk_len; (void)message; (void)msg_len; (void)signature; (void)sig_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_fips_p256_public_key(const uint8_t* private_key, size_t sk_len, CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    auto r = crypto::fips::P256::public_key_of(sp(private_key, sk_len));
    return put_result(out, r);
#else
    (void)private_key; (void)sk_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_fips_envelope_create(CryptoFipsEnvelope* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    auto r = crypto::fips::Envelope::create();
    if (r.is_err()) return fail_from(r.error().message);
    *out = new cipherbird_fips_envelope_s{ std::move(r.value()) };
    return succeed();
#else
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_fips_envelope_deserialise(
    const uint8_t* blob, size_t blob_len,
    CryptoFipsEnvelope* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    auto r = crypto::fips::Envelope::deserialise(sp(blob, blob_len));
    if (r.is_err()) return fail_from(r.error().message);
    *out = new cipherbird_fips_envelope_s{ std::move(r.value()) };
    return succeed();
#else
    (void)blob; (void)blob_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_fips_envelope_add_passphrase_slot(
    CryptoFipsEnvelope h, const uint8_t* passphrase, size_t len, unsigned iterations) try {
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "fips envelope: null handle");
    return status_of(h->env.add_passphrase_slot(sp(passphrase, len), iterations));
#else
    (void)h; (void)passphrase; (void)len; (void)iterations;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_fips_envelope_add_key_slot(
    CryptoFipsEnvelope h, const uint8_t* factor, size_t len) try {
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "fips envelope: null handle");
    return status_of(h->env.add_key_slot(sp(factor, len)));
#else
    (void)h; (void)factor; (void)len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_fips_envelope_unlock_with_passphrase(
    CryptoFipsEnvelope h, const uint8_t* passphrase, size_t len,
    CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "fips envelope: null handle");
    auto r = h->env.unlock_with_passphrase(sp(passphrase, len));
    return put_result(out, r);
#else
    (void)h; (void)passphrase; (void)len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_fips_envelope_unlock_with_key(
    CryptoFipsEnvelope h, const uint8_t* factor, size_t len,
    CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "fips envelope: null handle");
    auto r = h->env.unlock_with_key(sp(factor, len));
    return put_result(out, r);
#else
    (void)h; (void)factor; (void)len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_fips_envelope_remove_slot(CryptoFipsEnvelope h, size_t index) try {
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "fips envelope: null handle");
    return status_of(h->env.remove_slot(index));
#else
    (void)h; (void)index;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API size_t cipherbird_fips_envelope_slot_count(CryptoFipsEnvelope h) try {
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    return h ? h->env.slot_count() : 0;
#else
    (void)h;
    return 0;
#endif
} catch (...) { return 0; }

CRYPTO_API CryptoStatus cipherbird_fips_envelope_serialise(CryptoFipsEnvelope h, CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "fips envelope: null handle");
    return put(out, h->env.serialise());
#else
    (void)h;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API void cipherbird_fips_envelope_free(CryptoFipsEnvelope h) {
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    delete h;
#else
    (void)h;
#endif
}

CRYPTO_API CryptoStatus cipherbird_fips_hpke_p256_seal(
    const uint8_t* pkR, size_t pkR_len, const uint8_t* info, size_t info_len,
    const uint8_t* aad, size_t aad_len, const uint8_t* pt, size_t pt_len, CryptoBuffer* out_enc,
    CryptoBuffer* out) try {
    CL_OUT(out_enc);
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    auto r = crypto::fips::HpkeP256::seal(sp(pkR, pkR_len), sp(info, info_len), opt_sp(aad, aad_len), sp(pt, pt_len));
    if (r.is_err()) return fail_from(r.error().message);
    CryptoBuffer enc = to_cbuf(r.value().enc);
    CryptoBuffer ct{};
    try {
        ct = to_cbuf(r.value().ct);
    } catch (...) {
        cipherbird_buffer_free(&enc);
        throw;
    }
    *out_enc = enc;
    *out = ct;
    return succeed();
#else
    (void)pkR; (void)pkR_len; (void)info; (void)info_len; (void)aad; (void)aad_len; (void)pt; (void)pt_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_fips_hpke_p256_open(
    const uint8_t* enc, size_t enc_len, const uint8_t* skR, size_t skR_len,
    const uint8_t* pkR, size_t pkR_len, const uint8_t* info, size_t info_len,
    const uint8_t* aad, size_t aad_len, const uint8_t* ct, size_t ct_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    auto r = crypto::fips::HpkeP256::open(sp(enc, enc_len), sp(skR, skR_len), sp(pkR, pkR_len),
        sp(info, info_len), opt_sp(aad, aad_len), sp(ct, ct_len));
    return put_result(out, r);
#else
    (void)enc; (void)enc_len; (void)skR; (void)skR_len; (void)pkR; (void)pkR_len; (void)info; (void)info_len;
    (void)aad; (void)aad_len; (void)ct; (void)ct_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

}
