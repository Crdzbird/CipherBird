#pragma once

/**
 * ╔════════════════════════════════════════════════════════════════════════════╗
 * ║  crypto::symmetric::Aes256GcmSiv — nonce-misuse-resistant AEAD (RFC 8452)   ║
 * ║                                                                            ║
 * ║  Standard AEADs (AES-GCM, ChaCha20-Poly1305) catastrophically fail under   ║
 * ║  nonce reuse: a single repeat leaks the auth key and XOR of plaintexts.    ║
 * ║  AES-256-GCM-SIV degrades gracefully — a repeated (key, nonce, AAD,         ║
 * ║  plaintext) only reveals that the messages were identical; nothing else.   ║
 * ║  Use it when nonce uniqueness cannot be guaranteed, or when deterministic   ║
 * ║  encryption is desired.                                                     ║
 * ║                                                                            ║
 * ║  Backed by OpenSSL libcrypto's EVP (the library already links it).          ║
 * ║  Wire layout: [ nonce(12) | ciphertext | tag(16) ].                         ║
 * ║                                                                            ║
 * ║  Guarded by CIPHERBIRD_HAS_OPENSSL — builds without OpenSSL (e.g. WASM)      ║
 * ║  simply omit this type.                                                    ║
 * ╚════════════════════════════════════════════════════════════════════════════╝
 */

#ifdef CIPHERBIRD_HAS_OPENSSL

#include "types.hpp"
#include "detail/nonce.hpp"
#include "detail/openssl_threads.hpp"

#include <openssl/evp.h>
#include <sodium.h>        // randombytes_buf
#include <memory>
#include <span>

namespace crypto::symmetric {

class Aes256GcmSiv {
public:
    static constexpr std::size_t KEY_BYTES   = 32;
    static constexpr std::size_t NONCE_BYTES = 12;
    static constexpr std::size_t TAG_BYTES   = 16;
    static constexpr const char* ALG         = "AES-256-GCM-SIV";

    /// True if the linked OpenSSL provides AES-256-GCM-SIV. Every call here
    /// holds a detail::OpensslCall, so it is safe from many threads under
    /// signals.
    [[nodiscard]] static bool is_available() {
        const detail::OpensslCall call;
        if (!call.ready()) return false;
        CipherPtr c{EVP_CIPHER_fetch(nullptr, ALG, nullptr)};
        return c != nullptr;
    }

    [[nodiscard]] static SecureBuffer generate_key() {
        SecureBuffer k(KEY_BYTES);
        randombytes_buf(k.data(), KEY_BYTES);
        return k;
    }

    /// Encrypt → [ nonce(12) | ciphertext | tag(16) ].
    [[nodiscard]] static Result<PublicBuffer>
    encrypt(std::span<const uint8_t> plaintext,
            std::span<const uint8_t> key,
            std::span<const uint8_t> aad = {}) {
        if (key.size() != KEY_BYTES)
            return Result<PublicBuffer>::err("AES-256-GCM-SIV: key must be 32 bytes");
        if (!detail::fits_int(aad.size()) || !detail::fits_int(plaintext.size()))
            return Result<PublicBuffer>::err("AES-256-GCM-SIV: input too large");
        PublicBuffer out(NONCE_BYTES + plaintext.size() + TAG_BYTES);
        ::crypto::detail::fresh_nonce(out.data(), NONCE_BYTES);
        uint8_t* ct = out.data() + NONCE_BYTES;
        auto sealed = seal_core(key, aad, out.data(), plaintext.data(), ct, plaintext.size(), ct + plaintext.size());
        if (sealed.is_err()) return Result<PublicBuffer>::err(sealed.error().message);
        return Result<PublicBuffer>::ok(std::move(out));
    }

    /// Decrypt [ nonce(12) | ciphertext | tag(16) ]. Fails closed on tamper.
    [[nodiscard]] static Result<SecureBuffer>
    decrypt(std::span<const uint8_t> wire,
            std::span<const uint8_t> key,
            std::span<const uint8_t> aad = {}) {
        if (key.size() != KEY_BYTES)
            return Result<SecureBuffer>::err("AES-256-GCM-SIV: key must be 32 bytes");
        if (wire.size() < NONCE_BYTES + TAG_BYTES)
            return Result<SecureBuffer>::err("AES-256-GCM-SIV: ciphertext too short");
        const std::size_t ct_len = wire.size() - NONCE_BYTES - TAG_BYTES;
        const uint8_t* ct = wire.data() + NONCE_BYTES;
        SecureBuffer out(ct_len);
        auto opened = open_core(key, aad, wire.data(), ct, out.data(), ct_len, ct + ct_len);
        if (opened.is_err()) return Result<SecureBuffer>::err(opened.error().message);
        return Result<SecureBuffer>::ok(std::move(out));
    }

    /// Encrypts in place. `box` is laid out as encrypt() returns it,
    /// nonce(12) | plaintext | tag(16), with the plaintext already written:
    /// a fresh nonce is drawn, the plaintext becomes ciphertext and the tag
    /// is filled, so `box` ends up exactly as encrypt() would return it.
    [[nodiscard]] static Result<void>
    encrypt_in_place(std::span<uint8_t> box,
                     std::span<const uint8_t> key,
                     std::span<const uint8_t> aad = {}) {
        if (key.size() != KEY_BYTES)
            return Result<void>::err("AES-256-GCM-SIV: key must be 32 bytes");
        if (box.size() < NONCE_BYTES + TAG_BYTES)
            return Result<void>::err("AES-256-GCM-SIV: buffer too short");
        const std::size_t n = box.size() - NONCE_BYTES - TAG_BYTES;
        uint8_t* body = box.data() + NONCE_BYTES;
        ::crypto::detail::fresh_nonce(box.data(), NONCE_BYTES);
        return seal_core(key, aad, box.data(), body, body, n, body + n);
    }

    /// Decrypts in place a `box` laid out as encrypt() returns it. On success
    /// the plaintext is box[NONCE_BYTES, box.size() - TAG_BYTES). On failure
    /// the body may hold unauthenticated plaintext, so the caller must wipe it.
    [[nodiscard]] static Result<void>
    decrypt_in_place(std::span<uint8_t> box,
                     std::span<const uint8_t> key,
                     std::span<const uint8_t> aad = {}) {
        if (key.size() != KEY_BYTES)
            return Result<void>::err("AES-256-GCM-SIV: key must be 32 bytes");
        if (box.size() < NONCE_BYTES + TAG_BYTES)
            return Result<void>::err("AES-256-GCM-SIV: ciphertext too short");
        const std::size_t n = box.size() - NONCE_BYTES - TAG_BYTES;
        uint8_t* body = box.data() + NONCE_BYTES;
        return open_core(key, aad, box.data(), body, body, n, body + n);
    }

private:
    struct CipherDeleter { void operator()(EVP_CIPHER* c) const { if (c) EVP_CIPHER_free(c); } };
    struct CtxDeleter    { void operator()(EVP_CIPHER_CTX* c) const { if (c) EVP_CIPHER_CTX_free(c); } };
    using CipherPtr = std::unique_ptr<EVP_CIPHER, CipherDeleter>;
    using CtxPtr    = std::unique_ptr<EVP_CIPHER_CTX, CtxDeleter>;

    [[nodiscard]] static CipherPtr fetch() {
        return CipherPtr{EVP_CIPHER_fetch(nullptr, ALG, nullptr)};
    }

    /// Encrypts n bytes from `in` to `out` (equal or not overlapping) under
    /// `nonce`, and writes the tag. Holds a detail::OpensslCall. OpenSSL's
    /// GCM-SIV reads a null output as associated data and a null input as
    /// the final call, so an empty body passes a pointer to a dummy byte.
    [[nodiscard]] static Result<void>
    seal_core(std::span<const uint8_t> key, std::span<const uint8_t> aad, const uint8_t* nonce,
              const uint8_t* in, uint8_t* out, std::size_t n, uint8_t* tag) {
        const detail::OpensslCall call;
        if (!call.ready()) return Result<void>::err("AES-256-GCM-SIV: OpenSSL init failed");
        if (!detail::fits_int(aad.size()) || !detail::fits_int(n))
            return Result<void>::err("AES-256-GCM-SIV: input too large");
        auto cipher = fetch();
        if (!cipher) return Result<void>::err("AES-256-GCM-SIV: unavailable in this OpenSSL");
        CtxPtr ctx{EVP_CIPHER_CTX_new()};
        if (!ctx) return Result<void>::err("AES-256-GCM-SIV: ctx alloc failed");
        int len = 0;
        if (EVP_EncryptInit_ex2(ctx.get(), cipher.get(), nullptr, nullptr, nullptr) != 1 ||
            EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_IVLEN, NONCE_BYTES, nullptr) != 1 ||
            EVP_EncryptInit_ex2(ctx.get(), nullptr, key.data(), nonce, nullptr) != 1)
            return Result<void>::err("AES-256-GCM-SIV: init failed");
        if (!aad.empty() &&
            EVP_EncryptUpdate(ctx.get(), nullptr, &len, aad.data(), static_cast<int>(aad.size())) != 1)
            return Result<void>::err("AES-256-GCM-SIV: aad failed");
        uint8_t none = 0;
        if (EVP_EncryptUpdate(ctx.get(), n ? out : &none, &len, n ? in : &none, static_cast<int>(n)) != 1)
            return Result<void>::err("AES-256-GCM-SIV: encrypt failed");
        int fin = 0;
        if (EVP_EncryptFinal_ex(ctx.get(), out + len, &fin) != 1)
            return Result<void>::err("AES-256-GCM-SIV: finalize failed");
        if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_GET_TAG, TAG_BYTES, tag) != 1)
            return Result<void>::err("AES-256-GCM-SIV: get tag failed");
        return Result<void>::ok();
    }

    /// Decrypts n bytes from `in` to `out` (equal or not overlapping) and
    /// checks `tag`. Holds a detail::OpensslCall. An empty body passes a
    /// pointer to a dummy byte, as in seal_core.
    [[nodiscard]] static Result<void>
    open_core(std::span<const uint8_t> key, std::span<const uint8_t> aad, const uint8_t* nonce,
              const uint8_t* in, uint8_t* out, std::size_t n, const uint8_t* tag) {
        const detail::OpensslCall call;
        if (!call.ready()) return Result<void>::err("AES-256-GCM-SIV: OpenSSL init failed");
        if (!detail::fits_int(aad.size()) || !detail::fits_int(n + NONCE_BYTES + TAG_BYTES))
            return Result<void>::err("AES-256-GCM-SIV: input too large");
        auto cipher = fetch();
        if (!cipher) return Result<void>::err("AES-256-GCM-SIV: unavailable in this OpenSSL");
        CtxPtr ctx{EVP_CIPHER_CTX_new()};
        if (!ctx) return Result<void>::err("AES-256-GCM-SIV: ctx alloc failed");
        int len = 0;
        if (EVP_DecryptInit_ex2(ctx.get(), cipher.get(), nullptr, nullptr, nullptr) != 1 ||
            EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_IVLEN, NONCE_BYTES, nullptr) != 1 ||
            EVP_DecryptInit_ex2(ctx.get(), nullptr, key.data(), nonce, nullptr) != 1)
            return Result<void>::err("AES-256-GCM-SIV: init failed");
        if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_TAG, TAG_BYTES, const_cast<uint8_t*>(tag)) != 1)
            return Result<void>::err("AES-256-GCM-SIV: set tag failed");
        if (!aad.empty() &&
            EVP_DecryptUpdate(ctx.get(), nullptr, &len, aad.data(), static_cast<int>(aad.size())) != 1)
            return Result<void>::err("AES-256-GCM-SIV: aad failed");
        uint8_t none = 0;
        if (EVP_DecryptUpdate(ctx.get(), n ? out : &none, &len, n ? in : &none, static_cast<int>(n)) != 1)
            return Result<void>::err("AES-256-GCM-SIV: decryption failed (tampered?)");
        int fin = 0;
        if (EVP_DecryptFinal_ex(ctx.get(), out + len, &fin) != 1)
            return Result<void>::err("AES-256-GCM-SIV: authentication failed");
        return Result<void>::ok();
    }
};

} // namespace crypto::symmetric

#endif // CIPHERBIRD_HAS_OPENSSL
