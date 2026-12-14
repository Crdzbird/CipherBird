/*
 * The HPKE context handle and the suite selectors of the C ABI, shared by
 * the HPKE functions and the standards-track KEM envelopes.
 */
#ifndef CIPHERBIRD_BRIDGE_HPKE_HELPERS_HPP
#define CIPHERBIRD_BRIDGE_HPKE_HELPERS_HPP

#include <cipherbird/hpke.hpp>

struct cipherbird_hpke_context_s { crypto::Hpke::Context ctx; };

namespace {
inline crypto::Hpke::Kdf hpke_kdf(int k) {
    return k == CIPHERBIRD_HPKE_KDF_HKDF_SHA512 ? crypto::Hpke::Kdf::HkdfSha512
                                                : crypto::Hpke::Kdf::HkdfSha256;
}
inline crypto::Hpke::Aead hpke_aead(int a) {
    switch (a) {
        case CIPHERBIRD_HPKE_AEAD_AES_128_GCM: return crypto::Hpke::Aead::Aes128Gcm;
        case CIPHERBIRD_HPKE_AEAD_AES_256_GCM: return crypto::Hpke::Aead::Aes256Gcm;
        case CIPHERBIRD_HPKE_AEAD_EXPORT_ONLY: return crypto::Hpke::Aead::ExportOnly;
        default: return crypto::Hpke::Aead::ChaCha20Poly1305;
    }
}
inline crypto::Hpke::Mode hpke_mode(int m) {
    switch (m) {
        case CIPHERBIRD_HPKE_MODE_PSK: return crypto::Hpke::Mode::Psk;
        case CIPHERBIRD_HPKE_MODE_AUTH: return crypto::Hpke::Mode::Auth;
        case CIPHERBIRD_HPKE_MODE_AUTH_PSK: return crypto::Hpke::Mode::AuthPsk;
        default: return crypto::Hpke::Mode::Base;
    }
}
}

#endif
