/*
 * The HPKE context handle and the suite selectors of the C ABI, shared by
 * the HPKE functions and the standards-track KEM envelopes.
 */
#ifndef CIPHERBIRD_BRIDGE_HPKE_HELPERS_HPP
#define CIPHERBIRD_BRIDGE_HPKE_HELPERS_HPP

#include <cipherbird/hpke.hpp>

struct HpkeCtxImpl { crypto::Hpke::Context ctx; };

namespace {
inline crypto::Hpke::Kdf hpke_kdf(int k) {
    return k == 3 ? crypto::Hpke::Kdf::HkdfSha512 : crypto::Hpke::Kdf::HkdfSha256;
}
inline crypto::Hpke::Aead hpke_aead(int a) {
    switch (a) {
        case 1:     return crypto::Hpke::Aead::Aes128Gcm;
        case 2:     return crypto::Hpke::Aead::Aes256Gcm;
        case 0xFFFF: return crypto::Hpke::Aead::ExportOnly;
        default:    return crypto::Hpke::Aead::ChaCha20Poly1305;
    }
}
inline crypto::Hpke::Mode hpke_mode(int m) {
    switch (m) {
        case 1:  return crypto::Hpke::Mode::Psk;
        case 2:  return crypto::Hpke::Mode::Auth;
        case 3:  return crypto::Hpke::Mode::AuthPsk;
        default: return crypto::Hpke::Mode::Base;
    }
}
}

#endif
