/*
 * Keyring: envelope encryption with key slots.
 */
#include "internal.hpp"

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
#include "handles.hpp"
#include "vault_helpers.hpp"

namespace {
struct KeyringHardwareSlot { CryptoBuffer key_id; CryptoBuffer blob; };
}

extern "C" {

CRYPTO_API CryptoStatus cipherbird_keyring_create(CryptoKeyringHandle* out) try {
    CL_OUT(out);
    *out = new cipherbird_keyring_s{crypto::Keyring::create()};
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_keyring_add_device_slot(
    CryptoKeyringHandle kr, const uint8_t* factor_key, size_t len) try {
    if (!kr) return fail(CIPHERBIRD_E_ARGUMENT, "null keyring");
    return status_of(kr->kr.add_device_slot(sp(factor_key, len)));
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_keyring_add_passphrase_slot(
    CryptoKeyringHandle kr, const char* passphrase, int kdf_preset) try {
    if (!kr || !passphrase) return fail(CIPHERBIRD_E_ARGUMENT, "null keyring/passphrase");
    crypto::KdfParams params{};
    if (!vault_kdf_preset(kdf_preset, params)) return fail(CIPHERBIRD_E_ARGUMENT, "keyring: unknown KDF preset");
    return status_of(kr->kr.add_passphrase_slot(passphrase, params));
} CL_STATUS

CRYPTO_API size_t cipherbird_keyring_slot_count(CryptoKeyringHandle kr) try {
    if (!kr) return 0;
    return kr->kr.slot_count();
} catch (...) { return 0; }

CRYPTO_API CryptoStatus cipherbird_keyring_remove_slot(CryptoKeyringHandle kr, size_t index) try {
    if (!kr) return fail(CIPHERBIRD_E_ARGUMENT, "null keyring");
    return status_of(kr->kr.remove_slot(index));
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_keyring_serialise(CryptoKeyringHandle kr, CryptoBuffer* out) try {
    CL_OUT(out);
    if (!kr) return fail(CIPHERBIRD_E_ARGUMENT, "null keyring");
    return put(out, kr->kr.serialise());
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_keyring_deserialise(
    const uint8_t* blob, size_t len,
    CryptoKeyringHandle* out) try {
    CL_OUT(out);
    auto r = crypto::Keyring::deserialise(sp(blob, len));
    if (r.is_err()) {
        return fail_from(r.error().message);
    }
    *out = new cipherbird_keyring_s{std::move(r.value())};
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_keyring_unlock_with_device(
    CryptoKeyringHandle kr, const uint8_t* factor_key, size_t len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!kr) return fail(CIPHERBIRD_E_ARGUMENT, "null keyring");
    auto r = kr->kr.unlock_with_device(sp(factor_key, len));
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_keyring_add_hardware_slot(
    CryptoKeyringHandle kr, const uint8_t* key_id, size_t key_id_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!kr) return fail(CIPHERBIRD_E_ARGUMENT, "null keyring");
    auto r = kr->kr.add_hardware_slot(sp(key_id, key_id_len));
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_keyring_set_hardware_blob(
    CryptoKeyringHandle kr, size_t index, const uint8_t* blob, size_t blob_len) try {
    if (!kr) return fail(CIPHERBIRD_E_ARGUMENT, "null keyring");
    return status_of(kr->kr.set_hardware_blob(index, sp(blob, blob_len)));
} CL_STATUS

static_assert(CIPHERBIRD_SLOT_PASSPHRASE == static_cast<int>(crypto::Keyring::SlotType::Passphrase));
static_assert(CIPHERBIRD_SLOT_DEVICE == static_cast<int>(crypto::Keyring::SlotType::DeviceKey));
static_assert(CIPHERBIRD_SLOT_HARDWARE == static_cast<int>(crypto::Keyring::SlotType::HardwareWrapped));

CRYPTO_API CryptoStatus cipherbird_keyring_slot_type(CryptoKeyringHandle kr, size_t index, int* out_type) try {
    CL_OUT(out_type);
    if (!kr) return fail(CIPHERBIRD_E_ARGUMENT, "null keyring");
    auto r = kr->kr.slot_type(index);
    if (r.is_err()) return fail_from(r.error().message);
    *out_type = static_cast<int>(r.value());
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_keyring_hardware_slot(
    CryptoKeyringHandle kr, size_t index, CryptoBuffer* out_key_id, CryptoBuffer* out_blob) try {
    CL_OUT(out_key_id);
    CL_OUT(out_blob);
    if (!kr) return fail(CIPHERBIRD_E_ARGUMENT, "null keyring");
    auto r = kr->kr.hardware_slot(index);
    if (r.is_err()) return fail_from(r.error().message);
    const auto both = to_cbuf_all<KeyringHardwareSlot>(r.value().first.span(), r.value().second.span());
    *out_key_id = both.key_id;
    *out_blob = both.blob;
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_keyring_unlock_with_hardware(
    CryptoKeyringHandle kr, size_t index, const uint8_t* factor, size_t factor_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!kr) return fail(CIPHERBIRD_E_ARGUMENT, "null keyring");
    auto r = kr->kr.unlock_with_hardware(index, sp(factor, factor_len));
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_keyring_unlock_with_passphrase(
    CryptoKeyringHandle kr, const char* passphrase,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!kr || !passphrase) return fail(CIPHERBIRD_E_ARGUMENT, "null keyring/passphrase");
    auto r = kr->kr.unlock_with_passphrase(passphrase);
    return put_result(out, r);
} CL_STATUS

CRYPTO_API void cipherbird_keyring_free(CryptoKeyringHandle kr) {
    delete kr;
}

}
#endif
