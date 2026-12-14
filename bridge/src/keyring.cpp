/*
 * Keyring: envelope encryption with key slots.
 */
#include "internal.hpp"

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
#include "handles.hpp"
#include "vault_helpers.hpp"

extern "C" {

CRYPTO_API CryptoKeyringHandle cipherbird_keyring_create(void) try {
    return static_cast<CryptoKeyringHandle>(new KeyringImpl{crypto::Keyring::create()});
} CL_FAIL_PTR

CRYPTO_API int cipherbird_keyring_add_device_slot(
    CryptoKeyringHandle kr, const uint8_t* factor_key, size_t len) try {
    if (!kr) return 0;
    return static_cast<KeyringImpl*>(kr)->kr.add_device_slot(sp(factor_key, len)).is_ok() ? 1 : 0;
} CL_FAIL_INT

CRYPTO_API int cipherbird_keyring_add_passphrase_slot(
    CryptoKeyringHandle kr, const char* passphrase, int kdf_preset) try {
    if (!kr || !passphrase) return 0;
    crypto::KdfParams params{};
    if (!vault_kdf_preset(kdf_preset, params)) return 0;
    return static_cast<KeyringImpl*>(kr)->kr.add_passphrase_slot(passphrase, params).is_ok() ? 1 : 0;
} CL_FAIL_INT

CRYPTO_API size_t cipherbird_keyring_slot_count(CryptoKeyringHandle kr) try {
    if (!kr) return 0;
    return static_cast<KeyringImpl*>(kr)->kr.slot_count();
} CL_FAIL_SIZE

CRYPTO_API int cipherbird_keyring_remove_slot(CryptoKeyringHandle kr, size_t index) try {
    if (!kr) return 0;
    return static_cast<KeyringImpl*>(kr)->kr.remove_slot(index).is_ok() ? 1 : 0;
} CL_FAIL_INT

CRYPTO_API CryptoBufferResult cipherbird_keyring_serialise(CryptoKeyringHandle kr) try {
    if (!kr) return err_buf("null keyring");
    return ok_buf(static_cast<KeyringImpl*>(kr)->kr.serialise());
} CL_FAIL_BUFRES

CRYPTO_API CryptoKeyringHandle cipherbird_keyring_deserialise(
    const uint8_t* blob, size_t len, char** out_error) try {
    auto r = crypto::Keyring::deserialise(sp(blob, len));
    if (r.is_err()) {
        if (out_error) *out_error = dup_str(r.error().message);
        return nullptr;
    }
    if (out_error) *out_error = nullptr;
    return static_cast<CryptoKeyringHandle>(new KeyringImpl{std::move(r.value())});
} catch (...) { if (out_error) *out_error = dup_err_cstr("internal error"); return nullptr; }

CRYPTO_API CryptoBufferResult cipherbird_keyring_unlock_with_device(
    CryptoKeyringHandle kr, const uint8_t* factor_key, size_t len) try {
    if (!kr) return err_buf("null keyring");
    auto r = static_cast<KeyringImpl*>(kr)->kr.unlock_with_device(sp(factor_key, len));
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_keyring_add_hardware_slot(
    CryptoKeyringHandle kr, const uint8_t* key_id, size_t key_id_len) try {
    if (!kr) return err_buf("null keyring");
    auto r = static_cast<KeyringImpl*>(kr)->kr.add_hardware_slot(sp(key_id, key_id_len));
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
} CL_FAIL_BUFRES

CRYPTO_API int cipherbird_keyring_set_hardware_blob(
    CryptoKeyringHandle kr, size_t index, const uint8_t* blob, size_t blob_len) try {
    if (!kr) return 0;
    return static_cast<KeyringImpl*>(kr)->kr.set_hardware_blob(index, sp(blob, blob_len)).is_ok() ? 1 : 0;
} CL_FAIL_INT

CRYPTO_API int cipherbird_keyring_slot_type(CryptoKeyringHandle kr, size_t index) try {
    if (!kr) return -1;
    auto r = static_cast<KeyringImpl*>(kr)->kr.slot_type(index);
    return r.is_ok() ? static_cast<int>(r.value()) : -1;
} catch (...) { return -1; }

CRYPTO_API int cipherbird_keyring_hardware_slot(
    CryptoKeyringHandle kr, size_t index, CryptoBuffer* out_key_id, CryptoBuffer* out_blob) try {
    if (out_key_id) *out_key_id = CryptoBuffer{ nullptr, 0 };
    if (out_blob) *out_blob = CryptoBuffer{ nullptr, 0 };
    if (!kr) return 0;
    auto r = static_cast<KeyringImpl*>(kr)->kr.hardware_slot(index);
    if (r.is_err()) return 0;
    if (out_key_id) *out_key_id = to_cbuf(r.value().first.span());
    if (out_blob) *out_blob = to_cbuf(r.value().second.span());
    return 1;
} CL_FAIL_INT

CRYPTO_API CryptoBufferResult cipherbird_keyring_unlock_with_hardware(
    CryptoKeyringHandle kr, size_t index, const uint8_t* factor, size_t factor_len) try {
    if (!kr) return err_buf("null keyring");
    auto r = static_cast<KeyringImpl*>(kr)->kr.unlock_with_hardware(index, sp(factor, factor_len));
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_keyring_unlock_with_passphrase(
    CryptoKeyringHandle kr, const char* passphrase) try {
    if (!kr || !passphrase) return err_buf("null keyring/passphrase");
    auto r = static_cast<KeyringImpl*>(kr)->kr.unlock_with_passphrase(passphrase);
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
} CL_FAIL_BUFRES

CRYPTO_API void cipherbird_keyring_free(CryptoKeyringHandle kr) {
    delete static_cast<KeyringImpl*>(kr);
}

}
#endif
