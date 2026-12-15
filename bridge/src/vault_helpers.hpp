/*
 * The vault KDF presets and the packet conversions that the vault, keyring
 * and media entropy functions share.
 */
#ifndef CIPHERBIRD_BRIDGE_VAULT_HELPERS_HPP
#define CIPHERBIRD_BRIDGE_VAULT_HELPERS_HPP

#include "internal.hpp"
#include <cipherbird/vault.hpp>

namespace {
/* The vault and keyring KDF presets of the C ABI. Returns false for an
 * unknown preset. */
inline bool vault_kdf_preset(int preset, crypto::KdfParams& out) {
    switch (preset) {
    case CIPHERBIRD_KDF_INTERACTIVE:    out = crypto::KdfParams::interactive(); return true;
    case CIPHERBIRD_KDF_SENSITIVE:      out = crypto::KdfParams::sensitive(); return true;
    case CIPHERBIRD_KDF_WITHOUT_ARGON2: out = crypto::KdfParams::without_argon2(); return true;
    default: return false;
    }
}

/* All three buffers or none: a failed allocation frees what was made. */
inline CryptoPacket packet_from_cpp(const crypto::EncryptedPacket& pkt) {
    return to_cbuf_all<CryptoPacket>(pkt.ciphertext, pkt.signature, pkt.kdf_salt);
}

inline crypto::EncryptedPacket packet_to_cpp(const CryptoPacket* p) {
    return {
        sb_from(p->ciphertext),
        sb_from(p->signature),
        sb_from(p->kdf_salt)
    };
}
}

#endif
