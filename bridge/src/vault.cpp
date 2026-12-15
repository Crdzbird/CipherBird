/*
 * SecureVault and the asymmetric vault.
 */
#include "internal.hpp"

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
#include <cipherbird/vault.hpp>
#include "handles.hpp"
#include "vault_helpers.hpp"

struct cipherbird_vault_s { crypto::SecureVault vault; };

extern "C" {

CRYPTO_API CryptoStatus cipherbird_vault_create(
    const uint8_t* master_key, size_t mk_len, int kdf_preset,
    CryptoVaultHandle* out) try {
    CL_OUT(out);
    if (!master_key || mk_len < 32) return fail(CIPHERBIRD_E_ARGUMENT, "vault: master key must be at least 32 bytes");
    crypto::KdfParams params{};
    if (!vault_kdf_preset(kdf_preset, params)) return fail(CIPHERBIRD_E_ARGUMENT, "vault: unknown KDF preset");
    auto kp = crypto::SecureVault::generate_keypair();
    *out = new cipherbird_vault_s{crypto::SecureVault(sp(master_key, mk_len), std::move(kp), params)};
    return succeed();
} CL_STATUS

#ifdef CIPHERBIRD_HAS_MEDIA_ENTROPY
CRYPTO_API CryptoStatus cipherbird_vault_from_entropy(
    CryptoEntropyHandle entropy, int kdf_preset,
    CryptoVaultHandle* out) try {
    CL_OUT(out);
    if (!entropy) return fail(CIPHERBIRD_E_ARGUMENT, "vault: null entropy handle");
    auto* me = entropy;
    crypto::KdfParams params{};
    if (!vault_kdf_preset(kdf_preset, params)) return fail(CIPHERBIRD_E_ARGUMENT, "vault: unknown KDF preset");
    auto r = me->me.make_vault(params);
    if (r.is_err()) return fail_from(r.error().message);
    *out = new cipherbird_vault_s{std::move(r.value())};
    return succeed();
} CL_STATUS
#endif



CRYPTO_API CryptoStatus cipherbird_vault_seal(
    CryptoVaultHandle vault,
    const uint8_t* plaintext, size_t pt_len,
    const char* aad,
    CryptoPacket* out) try {
    CL_OUT(out);
    if (!vault) {
        return fail(CIPHERBIRD_E_ARGUMENT, "null vault handle");
    }
    if (!plaintext && pt_len != 0) return fail(CIPHERBIRD_E_ARGUMENT, "invalid argument: NULL pointer with a non-zero length");
    auto* v = vault;
    auto r = v->vault.seal(
        std::string_view(reinterpret_cast<const char*>(plaintext), pt_len),
        aad ? std::string_view(aad) : std::string_view{});
    if (r.is_err()) {
        return fail_from(r.error().message);
    }
    *out = packet_from_cpp(r.value());
    return succeed();
} CL_STATUS

#ifdef CIPHERBIRD_HAS_MEDIA_ENTROPY
CRYPTO_API CryptoStatus cipherbird_vault_seal_boosted(
    CryptoVaultHandle vault,
    const uint8_t* plaintext, size_t pt_len,
    const char* aad, CryptoEntropyHandle boost,
    CryptoPacket* out) try {
    CL_OUT(out);
    if (!vault || !boost) {
        return fail(CIPHERBIRD_E_ARGUMENT, "null handle");
    }
    if (!plaintext && pt_len != 0) return fail(CIPHERBIRD_E_ARGUMENT, "invalid argument: NULL pointer with a non-zero length");
    auto* v = vault;
    auto* me = boost;
    auto r = v->vault.seal(
        std::string_view(reinterpret_cast<const char*>(plaintext), pt_len),
        aad ? std::string_view(aad) : std::string_view{},
        me->me);
    if (r.is_err()) {
        return fail_from(r.error().message);
    }
    *out = packet_from_cpp(r.value());
    return succeed();
} CL_STATUS
#endif

CRYPTO_API CryptoStatus cipherbird_vault_open(
    CryptoVaultHandle vault,
    const CryptoPacket* packet, const char* aad,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!vault || !packet) return fail(CIPHERBIRD_E_ARGUMENT, "null handle/packet");
    auto* v = vault;
    auto pkt = packet_to_cpp(packet);
    auto r = v->vault.open(pkt, aad ? std::string_view(aad) : std::string_view{});
    return put_result(out, r);
} CL_STATUS

#ifdef CIPHERBIRD_HAS_MEDIA_ENTROPY
CRYPTO_API CryptoStatus cipherbird_vault_open_boosted(
    CryptoVaultHandle vault,
    const CryptoPacket* packet, const char* aad,
    CryptoEntropyHandle boost,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!vault || !packet || !boost) return fail(CIPHERBIRD_E_ARGUMENT, "null handle/packet/boost");
    auto* v = vault;
    auto* me = boost;
    auto pkt = packet_to_cpp(packet);
    auto r = v->vault.open(pkt,
        aad ? std::string_view(aad) : std::string_view{},
        me->me);
    return put_result(out, r);
} CL_STATUS
#endif

CRYPTO_API CryptoStatus cipherbird_vault_public_key(CryptoVaultHandle vault, CryptoBuffer* out) try {
    CL_OUT(out);
    if (!vault) return fail(CIPHERBIRD_E_ARGUMENT, "null handle");
    auto* v = vault;
    return put(out, v->vault.public_key());
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_packet_serialise(const CryptoPacket* packet, CryptoBuffer* out) try {
    CL_OUT(out);
    if (!packet) return fail(CIPHERBIRD_E_ARGUMENT, "null packet");
    auto pkt = packet_to_cpp(packet);
    auto wire = pkt.serialise();
    return put(out, wire);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_packet_deserialise(
    const uint8_t* data, size_t len,
    CryptoPacket* out) try {
    CL_OUT(out);
    auto r = crypto::EncryptedPacket::deserialise(sp(data, len));
    if (r.is_err()) return fail(CIPHERBIRD_E_FORMAT, r.error().message);
    *out = packet_from_cpp(r.value());
    return succeed();
} CL_STATUS

CRYPTO_API void cipherbird_vault_free(CryptoVaultHandle vault) {
    delete vault;
}


CRYPTO_API CryptoStatus cipherbird_asym_bundle_generate(CryptoAsymBundle* out) try {
    CL_OUT(out);
    auto b = crypto::AsymmetricVault::generate_bundle();
    return put_all(out, b.box_public, b.box_secret, b.sign_public, b.sign_secret);
} CL_STATUS

static crypto::AsymKeyBundle bundle_to_cpp(const CryptoAsymBundle* b) {
    return {
        sb_from(b->box_public),
        sb_from(b->box_secret),
        sb_from(b->sign_public),
        sb_from(b->sign_secret)
    };
}

CRYPTO_API CryptoStatus cipherbird_asym_vault_seal(
    const CryptoAsymBundle* sender,
    const uint8_t* recipient_box_pub, size_t rpub_len,
    const uint8_t* plaintext, size_t pt_len,
    const char* aad,
    CryptoPacket* out) try {
    CL_OUT(out);
    if (!sender) {
        return fail(CIPHERBIRD_E_ARGUMENT, "null sender");
    }
    if (!plaintext && pt_len != 0) return fail(CIPHERBIRD_E_ARGUMENT, "invalid argument: NULL pointer with a non-zero length");
    auto s = bundle_to_cpp(sender);
    auto r = crypto::AsymmetricVault::seal(
        std::string_view(reinterpret_cast<const char*>(plaintext), pt_len),
        s, sp(recipient_box_pub, rpub_len),
        aad ? std::string_view(aad) : std::string_view{});
    if (r.is_err()) {
        return fail_from(r.error().message);
    }
    *out = packet_from_cpp(r.value());
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_asym_vault_open(
    const CryptoPacket* packet,
    const CryptoAsymBundle* recipient,
    const uint8_t* sender_sign_pub, size_t spub_len,
    const char* aad,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!packet || !recipient) return fail(CIPHERBIRD_E_ARGUMENT, "null packet/recipient");
    auto pkt = packet_to_cpp(packet);
    auto rec = bundle_to_cpp(recipient);
    auto r = crypto::AsymmetricVault::open(
        pkt, rec, sp(sender_sign_pub, spub_len),
        aad ? std::string_view(aad) : std::string_view{});
    return put_result(out, r);
} CL_STATUS

}
#endif
