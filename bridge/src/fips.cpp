/*
 * The FIPS profile (C3).
 */
#include "internal.hpp"

#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
#include <cipherbird/fips/fips.hpp>
#endif

extern "C" {

#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
namespace {
bool fips_hash_of(int h, crypto::fips::Hash& out) {
    switch (h) {
        case 0: out = crypto::fips::Hash::Sha256; return true;
        case 1: out = crypto::fips::Hash::Sha384; return true;
        case 2: out = crypto::fips::Hash::Sha512; return true;
        case 3: out = crypto::fips::Hash::Sha3_256; return true;
        default: return false;
    }
}
struct FipsEnvelopeImpl { crypto::fips::Envelope env; };
CryptoResult fips_result(const crypto::Result<void>& r) {
    return r.is_err() ? CryptoResult{0, dup_str(r.error().message)} : CryptoResult{1, nullptr};
}
}
#define CL_FIPS_UNAVAILABLE "fips: not built; use -DCIPHERBIRD_PROFILE=fips"
#endif

CRYPTO_API int cipherbird_fips_available(void) {
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    return 1;
#else
    return 0;
#endif
}

CRYPTO_API CryptoResult cipherbird_fips_init(const char* module_dir, const char* config_file) try {
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    crypto::fips::Provider::Location where;
    if (module_dir) where.module_directory = module_dir;
    if (config_file) where.config_file = config_file;
    return fips_result(crypto::fips::Provider::init(where));
#else
    (void)module_dir; (void)config_file;
    return CryptoResult{0, dup_str(kNotInProfile)};
#endif
} CL_FAIL_RESULT

CRYPTO_API CryptoFipsStatus cipherbird_fips_status(void) try {
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    auto s = crypto::fips::Provider::status();
    return CryptoFipsStatus{ s.loaded ? 1 : 0, s.self_tests_passed ? 1 : 0, s.approved_mode ? 1 : 0,
        dup_str(s.provider_name), dup_str(s.provider_version), dup_str(s.module_directory), dup_str(s.config_file) };
#else
    return CryptoFipsStatus{ 0, 0, 0, nullptr, nullptr, nullptr, nullptr };
#endif
} catch (...) { return CryptoFipsStatus{ 0, 0, 0, nullptr, nullptr, nullptr, nullptr }; }

CRYPTO_API void cipherbird_fips_status_free(CryptoFipsStatus* s) {
    if (!s) return;
    std::free(s->provider_name); std::free(s->provider_version);
    std::free(s->module_directory); std::free(s->config_file);
    *s = CryptoFipsStatus{ 0, 0, 0, nullptr, nullptr, nullptr, nullptr };
}

CRYPTO_API CryptoBufferResult cipherbird_fips_digest(int hash, const uint8_t* data, size_t len) try {
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    crypto::fips::Hash h;
    if (!fips_hash_of(hash, h)) return err_buf("fips: unknown hash id");
    auto r = crypto::fips::Digest::compute(h, sp(data, len));
    return r.is_err() ? err_buf(r.error().message) : ok_buf(r.value());
#else
    (void)hash; (void)data; (void)len;
    return err_buf(kNotInProfile);
#endif
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_fips_hmac(int hash,
    const uint8_t* key, size_t key_len, const uint8_t* data, size_t len) try {
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    crypto::fips::Hash h;
    if (!fips_hash_of(hash, h)) return err_buf("fips: unknown hash id");
    auto r = crypto::fips::Hmac::compute(h, sp(key, key_len), sp(data, len));
    return r.is_err() ? err_buf(r.error().message) : ok_buf(r.value());
#else
    (void)hash; (void)key; (void)key_len; (void)data; (void)len;
    return err_buf(kNotInProfile);
#endif
} CL_FAIL_BUFRES

CRYPTO_API int cipherbird_fips_hmac_verify(int hash,
    const uint8_t* key, size_t key_len, const uint8_t* data, size_t len, const uint8_t* tag, size_t tag_len) try {
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    crypto::fips::Hash h;
    if (!fips_hash_of(hash, h)) return 0;
    return crypto::fips::Hmac::verify(h, sp(key, key_len), sp(data, len), sp(tag, tag_len)) ? 1 : 0;
#else
    (void)hash; (void)key; (void)key_len; (void)data; (void)len; (void)tag; (void)tag_len;
    return 0;
#endif
} CL_FAIL_INT

CRYPTO_API CryptoBufferResult cipherbird_fips_hkdf(int hash,
    const uint8_t* ikm, size_t ikm_len, const uint8_t* salt, size_t salt_len,
    const uint8_t* info, size_t info_len, size_t out_len) try {
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    crypto::fips::Hash h;
    if (!fips_hash_of(hash, h)) return err_buf("fips: unknown hash id");
    auto r = crypto::fips::Hkdf::derive(h, sp(ikm, ikm_len), sp(salt, salt_len), sp(info, info_len), out_len);
    return r.is_err() ? err_buf(r.error().message) : ok_buf(r.value());
#else
    (void)hash; (void)ikm; (void)ikm_len; (void)salt; (void)salt_len; (void)info; (void)info_len; (void)out_len;
    return err_buf(kNotInProfile);
#endif
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_fips_pbkdf2(int hash,
    const uint8_t* password, size_t password_len, const uint8_t* salt, size_t salt_len,
    unsigned iterations, size_t out_len) try {
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    crypto::fips::Hash h;
    if (!fips_hash_of(hash, h)) return err_buf("fips: unknown hash id");
    auto r = crypto::fips::Pbkdf2::derive(h, sp(password, password_len), sp(salt, salt_len), iterations, out_len);
    return r.is_err() ? err_buf(r.error().message) : ok_buf(r.value());
#else
    (void)hash; (void)password; (void)password_len; (void)salt; (void)salt_len; (void)iterations; (void)out_len;
    return err_buf(kNotInProfile);
#endif
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_fips_random(size_t n) try {
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    auto r = crypto::fips::Random::bytes(n);
    return r.is_err() ? err_buf(r.error().message) : ok_buf(r.value());
#else
    (void)n;
    return err_buf(kNotInProfile);
#endif
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_fips_aes_gcm_encrypt(
    const uint8_t* key, size_t key_len, const uint8_t* pt, size_t pt_len, const uint8_t* aad, size_t aad_len) try {
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    auto r = crypto::fips::Aes256Gcm::encrypt(sp(key, key_len), sp(pt, pt_len), opt_aad(aad, aad_len));
    return r.is_err() ? err_buf(r.error().message) : ok_buf(r.value());
#else
    (void)key; (void)key_len; (void)pt; (void)pt_len; (void)aad; (void)aad_len;
    return err_buf(kNotInProfile);
#endif
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_fips_aes_gcm_decrypt(
    const uint8_t* key, size_t key_len, const uint8_t* wire, size_t wire_len, const uint8_t* aad, size_t aad_len) try {
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    auto r = crypto::fips::Aes256Gcm::decrypt(sp(key, key_len), sp(wire, wire_len), opt_aad(aad, aad_len));
    return r.is_err() ? err_buf(r.error().message) : ok_buf(r.value());
#else
    (void)key; (void)key_len; (void)wire; (void)wire_len; (void)aad; (void)aad_len;
    return err_buf(kNotInProfile);
#endif
} CL_FAIL_BUFRES

CRYPTO_API CryptoKeyPair cipherbird_fips_p256_keygen(void) try {
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    auto r = crypto::fips::P256::generate_keypair();
    if (r.is_err()) return { null_buf(), null_buf() };
    return { to_cbuf(r.value().public_key), to_cbuf(r.value().private_key) };
#else
    return { null_buf(), null_buf() };
#endif
} CL_FAIL_KP

CRYPTO_API CryptoBufferResult cipherbird_fips_p256_ecdh(
    const uint8_t* private_key, size_t sk_len, const uint8_t* peer_public, size_t pk_len) try {
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    auto r = crypto::fips::P256::ecdh(sp(private_key, sk_len), sp(peer_public, pk_len));
    return r.is_err() ? err_buf(r.error().message) : ok_buf(r.value());
#else
    (void)private_key; (void)sk_len; (void)peer_public; (void)pk_len;
    return err_buf(kNotInProfile);
#endif
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_fips_p256_sign(
    const uint8_t* private_key, size_t sk_len, const uint8_t* message, size_t msg_len) try {
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    auto r = crypto::fips::P256::sign(sp(private_key, sk_len), sp(message, msg_len));
    return r.is_err() ? err_buf(r.error().message) : ok_buf(r.value());
#else
    (void)private_key; (void)sk_len; (void)message; (void)msg_len;
    return err_buf(kNotInProfile);
#endif
} CL_FAIL_BUFRES

CRYPTO_API int cipherbird_fips_p256_verify(
    const uint8_t* public_key, size_t pk_len, const uint8_t* message, size_t msg_len,
    const uint8_t* signature, size_t sig_len) try {
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    return crypto::fips::P256::verify(sp(public_key, pk_len), sp(message, msg_len), sp(signature, sig_len)) ? 1 : 0;
#else
    (void)public_key; (void)pk_len; (void)message; (void)msg_len; (void)signature; (void)sig_len;
    return 0;
#endif
} CL_FAIL_INT

CRYPTO_API CryptoBufferResult cipherbird_fips_p256_public_key(const uint8_t* private_key, size_t sk_len) try {
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    auto r = crypto::fips::P256::public_key_of(sp(private_key, sk_len));
    return r.is_err() ? err_buf(r.error().message) : ok_buf(r.value());
#else
    (void)private_key; (void)sk_len;
    return err_buf(kNotInProfile);
#endif
} CL_FAIL_BUFRES

CRYPTO_API CryptoFipsEnvelope cipherbird_fips_envelope_create(char** out_error) try {
    if (out_error) *out_error = nullptr;
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    auto r = crypto::fips::Envelope::create();
    if (r.is_err()) { if (out_error) *out_error = dup_str(r.error().message); return nullptr; }
    return static_cast<CryptoFipsEnvelope>(new FipsEnvelopeImpl{ std::move(r.value()) });
#else
    if (out_error) *out_error = dup_str(kNotInProfile);
    return nullptr;
#endif
} CL_FAIL_PTR

CRYPTO_API CryptoFipsEnvelope cipherbird_fips_envelope_deserialise(
    const uint8_t* blob, size_t blob_len, char** out_error) try {
    if (out_error) *out_error = nullptr;
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    auto r = crypto::fips::Envelope::deserialise(sp(blob, blob_len));
    if (r.is_err()) { if (out_error) *out_error = dup_str(r.error().message); return nullptr; }
    return static_cast<CryptoFipsEnvelope>(new FipsEnvelopeImpl{ std::move(r.value()) });
#else
    (void)blob; (void)blob_len;
    if (out_error) *out_error = dup_str(kNotInProfile);
    return nullptr;
#endif
} CL_FAIL_PTR

CRYPTO_API CryptoResult cipherbird_fips_envelope_add_passphrase_slot(
    CryptoFipsEnvelope h, const uint8_t* passphrase, size_t len, unsigned iterations) try {
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    auto* impl = static_cast<FipsEnvelopeImpl*>(h);
    if (!impl) return CryptoResult{0, dup_str("fips envelope: null handle")};
    return fips_result(impl->env.add_passphrase_slot(sp(passphrase, len), iterations));
#else
    (void)h; (void)passphrase; (void)len; (void)iterations;
    return CryptoResult{0, dup_str(kNotInProfile)};
#endif
} CL_FAIL_RESULT

CRYPTO_API CryptoResult cipherbird_fips_envelope_add_key_slot(
    CryptoFipsEnvelope h, const uint8_t* factor, size_t len) try {
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    auto* impl = static_cast<FipsEnvelopeImpl*>(h);
    if (!impl) return CryptoResult{0, dup_str("fips envelope: null handle")};
    return fips_result(impl->env.add_key_slot(sp(factor, len)));
#else
    (void)h; (void)factor; (void)len;
    return CryptoResult{0, dup_str(kNotInProfile)};
#endif
} CL_FAIL_RESULT

CRYPTO_API CryptoBufferResult cipherbird_fips_envelope_unlock_with_passphrase(
    CryptoFipsEnvelope h, const uint8_t* passphrase, size_t len) try {
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    auto* impl = static_cast<FipsEnvelopeImpl*>(h);
    if (!impl) return err_buf("fips envelope: null handle");
    auto r = impl->env.unlock_with_passphrase(sp(passphrase, len));
    return r.is_err() ? err_buf(r.error().message) : ok_buf(r.value());
#else
    (void)h; (void)passphrase; (void)len;
    return err_buf(kNotInProfile);
#endif
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_fips_envelope_unlock_with_key(
    CryptoFipsEnvelope h, const uint8_t* factor, size_t len) try {
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    auto* impl = static_cast<FipsEnvelopeImpl*>(h);
    if (!impl) return err_buf("fips envelope: null handle");
    auto r = impl->env.unlock_with_key(sp(factor, len));
    return r.is_err() ? err_buf(r.error().message) : ok_buf(r.value());
#else
    (void)h; (void)factor; (void)len;
    return err_buf(kNotInProfile);
#endif
} CL_FAIL_BUFRES

CRYPTO_API CryptoResult cipherbird_fips_envelope_remove_slot(CryptoFipsEnvelope h, size_t index) try {
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    auto* impl = static_cast<FipsEnvelopeImpl*>(h);
    if (!impl) return CryptoResult{0, dup_str("fips envelope: null handle")};
    return fips_result(impl->env.remove_slot(index));
#else
    (void)h; (void)index;
    return CryptoResult{0, dup_str(kNotInProfile)};
#endif
} CL_FAIL_RESULT

CRYPTO_API size_t cipherbird_fips_envelope_slot_count(CryptoFipsEnvelope h) try {
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    auto* impl = static_cast<FipsEnvelopeImpl*>(h);
    return impl ? impl->env.slot_count() : 0;
#else
    (void)h;
    return 0;
#endif
} CL_FAIL_SIZE

CRYPTO_API CryptoBufferResult cipherbird_fips_envelope_serialise(CryptoFipsEnvelope h) try {
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    auto* impl = static_cast<FipsEnvelopeImpl*>(h);
    if (!impl) return err_buf("fips envelope: null handle");
    return ok_buf(impl->env.serialise());
#else
    (void)h;
    return err_buf(kNotInProfile);
#endif
} CL_FAIL_BUFRES

CRYPTO_API void cipherbird_fips_envelope_free(CryptoFipsEnvelope h) {
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    delete static_cast<FipsEnvelopeImpl*>(h);
#else
    (void)h;
#endif
}

CRYPTO_API CryptoBufferResult cipherbird_fips_hpke_p256_seal(
    const uint8_t* pkR, size_t pkR_len, const uint8_t* info, size_t info_len,
    const uint8_t* aad, size_t aad_len, const uint8_t* pt, size_t pt_len, CryptoBuffer* out_enc) try {
    if (out_enc) *out_enc = CryptoBuffer{ nullptr, 0 };
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    auto r = crypto::fips::HpkeP256::seal(sp(pkR, pkR_len), sp(info, info_len), opt_aad(aad, aad_len), sp(pt, pt_len));
    if (r.is_err()) return err_buf(r.error().message);
    if (out_enc) *out_enc = to_cbuf(r.value().enc);
    return ok_buf(r.value().ct);
#else
    (void)pkR; (void)pkR_len; (void)info; (void)info_len; (void)aad; (void)aad_len; (void)pt; (void)pt_len;
    return err_buf(kNotInProfile);
#endif
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_fips_hpke_p256_open(
    const uint8_t* enc, size_t enc_len, const uint8_t* skR, size_t skR_len,
    const uint8_t* pkR, size_t pkR_len, const uint8_t* info, size_t info_len,
    const uint8_t* aad, size_t aad_len, const uint8_t* ct, size_t ct_len) try {
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    auto r = crypto::fips::HpkeP256::open(sp(enc, enc_len), sp(skR, skR_len), sp(pkR, pkR_len),
        sp(info, info_len), opt_aad(aad, aad_len), sp(ct, ct_len));
    return r.is_err() ? err_buf(r.error().message) : ok_buf(r.value());
#else
    (void)enc; (void)enc_len; (void)skR; (void)skR_len; (void)pkR; (void)pkR_len; (void)info; (void)info_len;
    (void)aad; (void)aad_len; (void)ct; (void)ct_len;
    return err_buf(kNotInProfile);
#endif
} CL_FAIL_BUFRES

}
