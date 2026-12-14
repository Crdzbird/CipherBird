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

CRYPTO_API CryptoVaultHandle cipherbird_vault_create(
    const uint8_t* master_key, size_t mk_len, int kdf_preset) try
{
    if (!master_key || mk_len < 32) return nullptr;
    crypto::KdfParams params{};
    if (!vault_kdf_preset(kdf_preset, params)) return nullptr;
    auto kp = crypto::SecureVault::generate_keypair();
    auto* h = new cipherbird_vault_s{crypto::SecureVault(sp(master_key, mk_len), std::move(kp), params)};
    return h;
} CL_FAIL_PTR

#ifdef CIPHERBIRD_HAS_MEDIA_ENTROPY
CRYPTO_API CryptoVaultHandle cipherbird_vault_from_entropy(
    CryptoEntropyHandle entropy, int kdf_preset) try
{
    if (!entropy) return nullptr;
    auto* me = entropy;
    crypto::KdfParams params{};
    if (!vault_kdf_preset(kdf_preset, params)) return nullptr;
    auto r = me->me.make_vault(params);
    if (r.is_err()) return nullptr;
    auto* h = new cipherbird_vault_s{std::move(r.value())};
    return h;
} CL_FAIL_PTR
#endif



CRYPTO_API CryptoPacket cipherbird_vault_seal(
    CryptoVaultHandle vault,
    const uint8_t* plaintext, size_t pt_len,
    const char* aad, char** out_error) try
{
    if (!vault) {
        set_error(out_error, "null vault handle");
        return {{}, {}, {}};
    }
    auto* v = vault;
    auto r = v->vault.seal(
        std::string_view(reinterpret_cast<const char*>(plaintext), pt_len),
        aad ? std::string_view(aad) : std::string_view{});
    if (r.is_err()) {
        set_error(out_error, r.error().message);
        return {{}, {}, {}};
    }
    clear_error(out_error);
    return packet_from_cpp(r.value());
} CL_FAIL_PKT

#ifdef CIPHERBIRD_HAS_MEDIA_ENTROPY
CRYPTO_API CryptoPacket cipherbird_vault_seal_boosted(
    CryptoVaultHandle vault,
    const uint8_t* plaintext, size_t pt_len,
    const char* aad, CryptoEntropyHandle boost, char** out_error) try
{
    if (!vault || !boost) {
        set_error(out_error, "null handle");
        return {{}, {}, {}};
    }
    auto* v = vault;
    auto* me = boost;
    auto r = v->vault.seal(
        std::string_view(reinterpret_cast<const char*>(plaintext), pt_len),
        aad ? std::string_view(aad) : std::string_view{},
        me->me);
    if (r.is_err()) {
        set_error(out_error, r.error().message);
        return {{}, {}, {}};
    }
    clear_error(out_error);
    return packet_from_cpp(r.value());
} CL_FAIL_PKT
#endif

CRYPTO_API CryptoBufferResult cipherbird_vault_open(
    CryptoVaultHandle vault,
    const CryptoPacket* packet, const char* aad) try
{
    if (!vault || !packet) return err_buf("null handle/packet");
    auto* v = vault;
    auto pkt = packet_to_cpp(packet);
    auto r = v->vault.open(pkt, aad ? std::string_view(aad) : std::string_view{});
    return buf_result(r);
} CL_FAIL_BUFRES

#ifdef CIPHERBIRD_HAS_MEDIA_ENTROPY
CRYPTO_API CryptoBufferResult cipherbird_vault_open_boosted(
    CryptoVaultHandle vault,
    const CryptoPacket* packet, const char* aad,
    CryptoEntropyHandle boost) try
{
    if (!vault || !packet || !boost) return err_buf("null handle/packet/boost");
    auto* v = vault;
    auto* me = boost;
    auto pkt = packet_to_cpp(packet);
    auto r = v->vault.open(pkt,
        aad ? std::string_view(aad) : std::string_view{},
        me->me);
    return buf_result(r);
} CL_FAIL_BUFRES
#endif

CRYPTO_API CryptoBufferResult cipherbird_vault_public_key(CryptoVaultHandle vault) try {
    if (!vault) return err_buf("null handle");
    auto* v = vault;
    return { to_cbuf(v->vault.public_key()), nullptr };
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_packet_serialise(const CryptoPacket* packet) try {
    if (!packet) return err_buf("null packet");
    auto pkt = packet_to_cpp(packet);
    auto wire = pkt.serialise();
    return ok_buf(wire);
} CL_FAIL_BUFRES

CRYPTO_API CryptoPacket cipherbird_packet_deserialise(
    const uint8_t* data, size_t len, char** out_error) try
{
    auto r = crypto::EncryptedPacket::deserialise(sp(data, len));
    if (r.is_err()) {
        set_error(out_error, r.error().message);
        return {{}, {}, {}};
    }
    clear_error(out_error);
    return packet_from_cpp(r.value());
} CL_FAIL_PKT

CRYPTO_API void cipherbird_vault_free(CryptoVaultHandle vault) {
    delete vault;
}


CRYPTO_API CryptoAsymBundle cipherbird_asym_bundle_generate(void) try {
    auto b = crypto::AsymmetricVault::generate_bundle();
    return to_cbuf_all<CryptoAsymBundle>(b.box_public, b.box_secret, b.sign_public, b.sign_secret);
} CL_FAIL_BUNDLE_NOERR

static crypto::AsymKeyBundle bundle_to_cpp(const CryptoAsymBundle* b) {
    return {
        sb_from(b->box_public),
        sb_from(b->box_secret),
        sb_from(b->sign_public),
        sb_from(b->sign_secret)
    };
}

CRYPTO_API CryptoPacket cipherbird_asym_vault_seal(
    const CryptoAsymBundle* sender,
    const uint8_t* recipient_box_pub, size_t rpub_len,
    const uint8_t* plaintext, size_t pt_len,
    const char* aad, char** out_error) try
{
    if (!sender) {
        set_error(out_error, "null sender");
        return {{}, {}, {}};
    }
    auto s = bundle_to_cpp(sender);
    auto r = crypto::AsymmetricVault::seal(
        std::string_view(reinterpret_cast<const char*>(plaintext), pt_len),
        s, sp(recipient_box_pub, rpub_len),
        aad ? std::string_view(aad) : std::string_view{});
    if (r.is_err()) {
        set_error(out_error, r.error().message);
        return {{}, {}, {}};
    }
    clear_error(out_error);
    return packet_from_cpp(r.value());
} CL_FAIL_PKT

CRYPTO_API CryptoBufferResult cipherbird_asym_vault_open(
    const CryptoPacket* packet,
    const CryptoAsymBundle* recipient,
    const uint8_t* sender_sign_pub, size_t spub_len,
    const char* aad) try
{
    if (!packet || !recipient) return err_buf("null packet/recipient");
    auto pkt = packet_to_cpp(packet);
    auto rec = bundle_to_cpp(recipient);
    auto r = crypto::AsymmetricVault::open(
        pkt, rec, sp(sender_sign_pub, spub_len),
        aad ? std::string_view(aad) : std::string_view{});
    return buf_result(r);
} CL_FAIL_BUFRES

}
#endif
