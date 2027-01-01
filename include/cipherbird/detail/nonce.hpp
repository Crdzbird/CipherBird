#pragma once
/// Fresh bytes for public nonces: the random value an AEAD box carries in
/// front of its ciphertext.
///
/// A nonce is not secret; it only has to be unpredictable enough never to
/// repeat under one key. Drawing it is the largest cost of sealing a short
/// message: libsodium's randombytes_buf asks the kernel on every call
/// (getentropy on Apple systems, getrandom on Linux), about 1.2 us on an
/// Apple M3 against 0.1 us for AES-256-GCM over 64 bytes.
///
/// Apple systems and Android keep a CSPRNG in their C library for this,
/// arc4random_buf: seeded and reseeded by the kernel, reset in a forked
/// child, and several times cheaper than a kernel call. There the nonce comes
/// from it. Every other system keeps randombytes_buf: glibc's arc4random_buf
/// is the same kernel call under another name, and musl, Windows and the web
/// have none.
///
/// The library keeps no random state of its own here, so a process image
/// that is copied while running (a virtual machine snapshot) holds nothing
/// that this file would hand out twice. Keys, seeds and salts do not use this
/// function; they stay on randombytes_buf.

#include <sodium.h>
#include <cstddef>
#include <cstdint>
#include <cstdlib>

namespace crypto::detail {

/// Writes len fresh random bytes to out, for use as a public nonce.
inline void fresh_nonce(uint8_t* out, std::size_t len) noexcept {
#if defined(__APPLE__) || defined(__ANDROID__)
    arc4random_buf(out, len);
#else
    randombytes_buf(out, len);
#endif
}

}
