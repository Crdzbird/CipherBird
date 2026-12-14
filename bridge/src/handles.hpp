/*
 * The handle types that more than one translation unit of the bridge uses:
 * a keyring is opened by the keyring functions and by the Suite, a media
 * entropy handle by the media entropy functions and by the vault.
 */
#ifndef CIPHERBIRD_BRIDGE_HANDLES_HPP
#define CIPHERBIRD_BRIDGE_HANDLES_HPP

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
#include <cipherbird/keyring.hpp>
struct cipherbird_keyring_s { crypto::Keyring kr; };
#endif
#ifdef CIPHERBIRD_HAS_MEDIA_ENTROPY
#include <cipherbird/media_entropy.hpp>
struct cipherbird_entropy_s { crypto::entropy::MediaEntropy me; };
#endif

#endif
