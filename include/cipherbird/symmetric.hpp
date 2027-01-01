#pragma once

/**
 * crypto::symmetric — Standalone bidirectional symmetric-key encryption
 *
 *   XChaCha20Poly1305 — recommended default AEAD (192-bit nonce)
 *   Aes256Gcm         — hardware-accelerated AEAD (AES-NI / ARMv8)
 *   SecretStream      — streaming AEAD for large data (ratcheting keys)
 *
 * All ciphers prepend the nonce to the ciphertext output automatically.
 * Output layout: [ nonce | ciphertext | MAC ]
 */

#include "types.hpp"
#include "detail/ct.hpp"
#include "detail/nonce.hpp"
#include <sodium.h>
#include <array>
#include <cstring>
#ifdef CIPHERBIRD_HAS_OPENSSL
#include <openssl/evp.h>
#include "detail/openssl_threads.hpp"
#include <memory>
#endif
#include <string_view>

namespace crypto::symmetric {

// ─────────────────────────────────────────────────────────────────────────────
// XChaCha20-Poly1305 — recommended default
//   192-bit nonce — random nonce reuse is safe in practice
//   No hardware requirement — fast on all platforms
// ─────────────────────────────────────────────────────────────────────────────
class XChaCha20Poly1305 {
public:
    static constexpr std::size_t KEY_BYTES   = crypto_aead_xchacha20poly1305_ietf_KEYBYTES; // 32
    static constexpr std::size_t NONCE_BYTES = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES; // 24
    static constexpr std::size_t MAC_BYTES   = crypto_aead_xchacha20poly1305_ietf_ABYTES;    // 16

    [[nodiscard]] static SecureBuffer generate_key() {
        SecureBuffer k(KEY_BYTES);
        crypto_aead_xchacha20poly1305_ietf_keygen(k.data());
        return k;
    }

    /// Output: [ nonce(24) | ciphertext | MAC(16) ]
    [[nodiscard]] static Result<PublicBuffer>
    encrypt(std::span<const uint8_t> plaintext,
            std::span<const uint8_t> key,
            std::span<const uint8_t> aad = {}) {
        if (key.size() != KEY_BYTES)
            return Result<PublicBuffer>::err("XChaCha20: invalid key");
        PublicBuffer out(NONCE_BYTES + plaintext.size() + MAC_BYTES);
        ::crypto::detail::fresh_nonce(out.data(), NONCE_BYTES);
        unsigned long long ct_len = 0;
        if (crypto_aead_xchacha20poly1305_ietf_encrypt(
                out.data() + NONCE_BYTES, &ct_len,
                plaintext.data(), plaintext.size(),
                aad.empty() ? nullptr : aad.data(), aad.size(),
                nullptr, out.data(), key.data()) != 0)
            return Result<PublicBuffer>::err("XChaCha20: encryption failed");
        out.resize(NONCE_BYTES + static_cast<std::size_t>(ct_len));
        return Result<PublicBuffer>::ok(std::move(out));
    }

    [[nodiscard]] static Result<PublicBuffer>
    encrypt(std::string_view plaintext,
            std::span<const uint8_t> key,
            std::string_view aad = {}) {
        return encrypt(
            { reinterpret_cast<const uint8_t*>(plaintext.data()), plaintext.size() },
            key,
            { reinterpret_cast<const uint8_t*>(aad.data()), aad.size() });
    }

    /// Input: [ nonce(24) | ciphertext | MAC(16) ]
    [[nodiscard]] static Result<SecureBuffer>
    decrypt(std::span<const uint8_t> ciphertext_with_nonce,
            std::span<const uint8_t> key,
            std::span<const uint8_t> aad = {}) {
        if (key.size() != KEY_BYTES)
            return Result<SecureBuffer>::err("XChaCha20: invalid key");
        if (ciphertext_with_nonce.size() < NONCE_BYTES + MAC_BYTES)
            return Result<SecureBuffer>::err("XChaCha20: ciphertext too short");
        const uint8_t* nonce = ciphertext_with_nonce.data();
        const uint8_t* ct    = ciphertext_with_nonce.data() + NONCE_BYTES;
        std::size_t    ct_len = ciphertext_with_nonce.size() - NONCE_BYTES;
        SecureBuffer out(ct_len - MAC_BYTES);
        unsigned long long pt_len = 0;
        const int verdict = crypto_aead_xchacha20poly1305_ietf_decrypt(
                out.data(), &pt_len, nullptr,
                ct, ct_len,
                aad.empty() ? nullptr : aad.data(), aad.size(),
                nonce, key.data());
        detail::ct_declassify(&verdict, sizeof verdict);
        detail::ct_declassify(&pt_len, sizeof pt_len);
        if (verdict != 0)
            return Result<SecureBuffer>::err("XChaCha20: decryption failed (tampered?)");
        out.resize(static_cast<std::size_t>(pt_len));
        return Result<SecureBuffer>::ok(std::move(out));
    }

    /// Encrypts in place. `box` is laid out as encrypt() returns it,
    /// nonce(24) | plaintext | tag(16), with the plaintext already written:
    /// a fresh nonce is drawn, the plaintext becomes ciphertext and the tag
    /// is filled, so `box` ends up exactly as encrypt() would return it.
    [[nodiscard]] static Result<void>
    encrypt_in_place(std::span<uint8_t> box,
                     std::span<const uint8_t> key,
                     std::span<const uint8_t> aad = {}) {
        if (key.size() != KEY_BYTES)
            return Result<void>::err("XChaCha20: invalid key");
        if (box.size() < NONCE_BYTES + MAC_BYTES)
            return Result<void>::err("XChaCha20: buffer too short");
        const std::size_t n = box.size() - NONCE_BYTES - MAC_BYTES;
        uint8_t* body = box.data() + NONCE_BYTES;
        ::crypto::detail::fresh_nonce(box.data(), NONCE_BYTES);
        if (crypto_aead_xchacha20poly1305_ietf_encrypt_detached(
                body, body + n, nullptr, body, n,
                aad.empty() ? nullptr : aad.data(), aad.size(),
                nullptr, box.data(), key.data()) != 0)
            return Result<void>::err("XChaCha20: encryption failed");
        return Result<void>::ok();
    }

    /// Decrypts in place a `box` laid out as encrypt() returns it. On success
    /// the plaintext is box[NONCE_BYTES, box.size() - MAC_BYTES). On failure
    /// the body holds no plaintext.
    [[nodiscard]] static Result<void>
    decrypt_in_place(std::span<uint8_t> box,
                     std::span<const uint8_t> key,
                     std::span<const uint8_t> aad = {}) {
        if (key.size() != KEY_BYTES)
            return Result<void>::err("XChaCha20: invalid key");
        if (box.size() < NONCE_BYTES + MAC_BYTES)
            return Result<void>::err("XChaCha20: ciphertext too short");
        const std::size_t n = box.size() - NONCE_BYTES - MAC_BYTES;
        uint8_t* body = box.data() + NONCE_BYTES;
        const int verdict = crypto_aead_xchacha20poly1305_ietf_decrypt_detached(
                body, nullptr, body, n, body + n,
                aad.empty() ? nullptr : aad.data(), aad.size(),
                box.data(), key.data());
        detail::ct_declassify(&verdict, sizeof verdict);
        if (verdict != 0)
            return Result<void>::err("XChaCha20: decryption failed (tampered?)");
        return Result<void>::ok();
    }
};

// ─────────────────────────────────────────────────────────────────────────────
// AES-256-GCM — hardware-accelerated on AES-NI / ARMv8 Crypto CPUs
// Always call is_available() before use.
// Output: [ nonce(12) | ciphertext | MAC(16) ]
//
// ⚠ NONCE SAFETY: AES-GCM uses a 96-bit random nonce.  Birthday-bound
//   collision probability exceeds 2^−32 after ~2^32 (~4 billion) encrypt
//   calls under the SAME key.  For high-volume use, prefer XChaCha20Poly1305
//   (192-bit nonce, safe to ~2^80 messages).  If you must use AES-GCM at
//   scale, rotate the key well before 2^32 messages.
// ─────────────────────────────────────────────────────────────────────────────
class Aes256Gcm {
public:
    static constexpr std::size_t KEY_BYTES   = crypto_aead_aes256gcm_KEYBYTES;  // 32
    static constexpr std::size_t NONCE_BYTES = crypto_aead_aes256gcm_NPUBBYTES; // 12
    static constexpr std::size_t MAC_BYTES   = crypto_aead_aes256gcm_ABYTES;    // 16

    [[nodiscard]] static bool is_available() noexcept {
        return hardware_available() || portable_available();
    }

    [[nodiscard]] static bool hardware_available() noexcept {
        return crypto_aead_aes256gcm_is_available() != 0;
    }

    [[nodiscard]] static constexpr bool portable_available() noexcept {
#ifdef CIPHERBIRD_HAS_OPENSSL
        return true;
#else
        return false;
#endif
    }

    [[nodiscard]] static SecureBuffer generate_key() {
        SecureBuffer k(KEY_BYTES);
        crypto_aead_aes256gcm_keygen(k.data());
        return k;
    }

    [[nodiscard]] static Result<PublicBuffer>
    encrypt(std::span<const uint8_t> plaintext,
            std::span<const uint8_t> key,
            std::span<const uint8_t> aad = {}) {
        if (!hardware_available())
            return encrypt_portable(plaintext, key, aad);
        if (key.size() != KEY_BYTES)
            return Result<PublicBuffer>::err("AES-256-GCM: invalid key");
        PublicBuffer out(NONCE_BYTES + plaintext.size() + MAC_BYTES);
        ::crypto::detail::fresh_nonce(out.data(), NONCE_BYTES);
        unsigned long long ct_len = 0;
        if (crypto_aead_aes256gcm_encrypt(
                out.data() + NONCE_BYTES, &ct_len,
                plaintext.data(), plaintext.size(),
                aad.empty() ? nullptr : aad.data(), aad.size(),
                nullptr, out.data(), key.data()) != 0)
            return Result<PublicBuffer>::err("AES-256-GCM: encryption failed");
        out.resize(NONCE_BYTES + static_cast<std::size_t>(ct_len));
        return Result<PublicBuffer>::ok(std::move(out));
    }

    [[nodiscard]] static Result<SecureBuffer>
    decrypt(std::span<const uint8_t> ciphertext_with_nonce,
            std::span<const uint8_t> key,
            std::span<const uint8_t> aad = {}) {
        if (!hardware_available())
            return decrypt_portable(ciphertext_with_nonce, key, aad);
        if (key.size() != KEY_BYTES)
            return Result<SecureBuffer>::err("AES-256-GCM: invalid key");
        if (ciphertext_with_nonce.size() < NONCE_BYTES + MAC_BYTES)
            return Result<SecureBuffer>::err("AES-256-GCM: ciphertext too short");
        const uint8_t* nonce  = ciphertext_with_nonce.data();
        const uint8_t* ct     = ciphertext_with_nonce.data() + NONCE_BYTES;
        std::size_t    ct_len = ciphertext_with_nonce.size() - NONCE_BYTES;
        SecureBuffer out(ct_len - MAC_BYTES);
        unsigned long long pt_len = 0;
        const int verdict = crypto_aead_aes256gcm_decrypt(
                out.data(), &pt_len, nullptr,
                ct, ct_len,
                aad.empty() ? nullptr : aad.data(), aad.size(),
                nonce, key.data());
        detail::ct_declassify(&verdict, sizeof verdict);
        detail::ct_declassify(&pt_len, sizeof pt_len);
        if (verdict != 0)
            return Result<SecureBuffer>::err("AES-256-GCM: decryption failed (tampered?)");
        out.resize(static_cast<std::size_t>(pt_len));
        return Result<SecureBuffer>::ok(std::move(out));
    }

    /// The OpenSSL EVP path. Used automatically where libsodium's AES-GCM is
    /// unavailable (CPUs without AES instructions, WebAssembly). Output is
    /// byte-interchangeable with the hardware path: [ nonce(12) | ciphertext | MAC(16) ].
    [[nodiscard]] static Result<PublicBuffer>
    encrypt_portable(std::span<const uint8_t> plaintext,
                     std::span<const uint8_t> key,
                     std::span<const uint8_t> aad = {}) {
        if (!portable_available())
            return Result<PublicBuffer>::err("AES-256-GCM: not available on this CPU");
        if (key.size() != KEY_BYTES)
            return Result<PublicBuffer>::err("AES-256-GCM: invalid key");
        PublicBuffer out(NONCE_BYTES + plaintext.size() + MAC_BYTES);
        ::crypto::detail::fresh_nonce(out.data(), NONCE_BYTES);
        std::array<uint8_t, NONCE_BYTES> nonce{};
        std::memcpy(nonce.data(), out.data(), NONCE_BYTES);
        return evp_gcm(true, key, std::span<const uint8_t>(nonce), aad, plaintext, std::move(out));
    }

    /// The OpenSSL EVP path for [decrypt]; see [encrypt_portable].
    [[nodiscard]] static Result<SecureBuffer>
    decrypt_portable(std::span<const uint8_t> ciphertext_with_nonce,
                     std::span<const uint8_t> key,
                     std::span<const uint8_t> aad = {}) {
        if (!portable_available())
            return Result<SecureBuffer>::err("AES-256-GCM: not available on this CPU");
        if (key.size() != KEY_BYTES)
            return Result<SecureBuffer>::err("AES-256-GCM: invalid key");
        if (ciphertext_with_nonce.size() < NONCE_BYTES + MAC_BYTES)
            return Result<SecureBuffer>::err("AES-256-GCM: ciphertext too short");
        SecureBuffer out(ciphertext_with_nonce.size() - NONCE_BYTES - MAC_BYTES);
        return evp_gcm(false, key, ciphertext_with_nonce.first(NONCE_BYTES), aad,
                       ciphertext_with_nonce.subspan(NONCE_BYTES), std::move(out));
    }

private:
#ifdef CIPHERBIRD_HAS_OPENSSL
    template <class Buffer>
    static Result<Buffer> evp_gcm(bool encrypt, std::span<const uint8_t> key,
                                  std::span<const uint8_t> nonce, std::span<const uint8_t> aad,
                                  std::span<const uint8_t> in, Buffer out) {
        const detail::OpensslCall call;
        if (!call.ready()) return Result<Buffer>::err("AES-256-GCM: OpenSSL init failed");
        struct CipherFree { void operator()(EVP_CIPHER* c) const { if (c) EVP_CIPHER_free(c); } };
        struct CtxFree { void operator()(EVP_CIPHER_CTX* c) const { if (c) EVP_CIPHER_CTX_free(c); } };
        std::unique_ptr<EVP_CIPHER, CipherFree> cipher{ EVP_CIPHER_fetch(nullptr, "AES-256-GCM", nullptr) };
        std::unique_ptr<EVP_CIPHER_CTX, CtxFree> ctx{ EVP_CIPHER_CTX_new() };
        if (!cipher || !ctx)
            return Result<Buffer>::err("AES-256-GCM: OpenSSL init failed");
        if (!detail::fits_int(aad.size()) || !detail::fits_int(in.size()))
            return Result<Buffer>::err("AES-256-GCM: input too large");
        int len = 0;
        if (encrypt) {
            uint8_t* body = out.data() + NONCE_BYTES;
            if (EVP_EncryptInit_ex2(ctx.get(), cipher.get(), nullptr, nullptr, nullptr) != 1 ||
                EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_IVLEN, static_cast<int>(NONCE_BYTES), nullptr) != 1 ||
                EVP_EncryptInit_ex2(ctx.get(), nullptr, key.data(), nonce.data(), nullptr) != 1)
                return Result<Buffer>::err("AES-256-GCM: encryption failed");
            if (!aad.empty() && EVP_EncryptUpdate(ctx.get(), nullptr, &len, aad.data(), static_cast<int>(aad.size())) != 1)
                return Result<Buffer>::err("AES-256-GCM: encryption failed");
            if (!in.empty() && EVP_EncryptUpdate(ctx.get(), body, &len, in.data(), static_cast<int>(in.size())) != 1)
                return Result<Buffer>::err("AES-256-GCM: encryption failed");
            int final_len = 0;
            if (EVP_EncryptFinal_ex(ctx.get(), body + in.size(), &final_len) != 1 ||
                EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_GET_TAG, static_cast<int>(MAC_BYTES), body + in.size()) != 1)
                return Result<Buffer>::err("AES-256-GCM: encryption failed");
            return Result<Buffer>::ok(std::move(out));
        }
        const std::size_t ct_len = in.size() - MAC_BYTES;
        if (EVP_DecryptInit_ex2(ctx.get(), cipher.get(), nullptr, nullptr, nullptr) != 1 ||
            EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_IVLEN, static_cast<int>(NONCE_BYTES), nullptr) != 1 ||
            EVP_DecryptInit_ex2(ctx.get(), nullptr, key.data(), nonce.data(), nullptr) != 1)
            return Result<Buffer>::err("AES-256-GCM: decryption failed (tampered?)");
        if (!aad.empty() && EVP_DecryptUpdate(ctx.get(), nullptr, &len, aad.data(), static_cast<int>(aad.size())) != 1)
            return Result<Buffer>::err("AES-256-GCM: decryption failed (tampered?)");
        if (ct_len > 0 && EVP_DecryptUpdate(ctx.get(), out.data(), &len, in.data(), static_cast<int>(ct_len)) != 1)
            return Result<Buffer>::err("AES-256-GCM: decryption failed (tampered?)");
        uint8_t tag[MAC_BYTES];
        std::memcpy(tag, in.data() + ct_len, MAC_BYTES);
        int final_len = 0;
        if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_TAG, static_cast<int>(MAC_BYTES), tag) != 1 ||
            EVP_DecryptFinal_ex(ctx.get(), out.data() + len, &final_len) != 1)
            return Result<Buffer>::err("AES-256-GCM: decryption failed (tampered?)");
        return Result<Buffer>::ok(std::move(out));
    }
#else
    template <class Buffer>
    static Result<Buffer> evp_gcm(bool, std::span<const uint8_t>, std::span<const uint8_t>,
                                  std::span<const uint8_t>, std::span<const uint8_t>, Buffer) {
        return Result<Buffer>::err("AES-256-GCM: not available on this CPU");
    }
#endif
};

// ─────────────────────────────────────────────────────────────────────────────
// SecretStream — streaming AEAD for large files / data
//   Per-chunk authentication + ratcheting key material
// ─────────────────────────────────────────────────────────────────────────────
class SecretStream {
public:
    static constexpr std::size_t KEY_BYTES    = crypto_secretstream_xchacha20poly1305_KEYBYTES;
    static constexpr std::size_t HEADER_BYTES = crypto_secretstream_xchacha20poly1305_HEADERBYTES;
    static constexpr std::size_t MAC_BYTES    = crypto_secretstream_xchacha20poly1305_ABYTES;

    static constexpr uint8_t TAG_MESSAGE = crypto_secretstream_xchacha20poly1305_TAG_MESSAGE;
    static constexpr uint8_t TAG_FINAL   = crypto_secretstream_xchacha20poly1305_TAG_FINAL;
    static constexpr uint8_t TAG_PUSH    = crypto_secretstream_xchacha20poly1305_TAG_PUSH;
    static constexpr uint8_t TAG_REKEY   = crypto_secretstream_xchacha20poly1305_TAG_REKEY;

    [[nodiscard]] static SecureBuffer generate_key() {
        SecureBuffer k(KEY_BYTES);
        crypto_secretstream_xchacha20poly1305_keygen(k.data());
        return k;
    }

    class Encryptor {
    public:
        explicit Encryptor(std::span<const uint8_t> key) {
            if (key.size() != KEY_BYTES) throw std::invalid_argument("SecretStream: bad key");
            header_.resize(HEADER_BYTES);
            crypto_secretstream_xchacha20poly1305_init_push(&st_, header_.data(), key.data());
        }
        ~Encryptor() { sodium_memzero(&st_, sizeof(st_)); }  // wipe ratchet key material

        // Non-copyable (copying the ratchet state would enable nonce reuse).
        // Move transfers the state and wipes the source.
        Encryptor(const Encryptor&)            = delete;
        Encryptor& operator=(const Encryptor&) = delete;
        Encryptor(Encryptor&& o) noexcept : header_(std::move(o.header_)) {
            std::memcpy(&st_, &o.st_, sizeof(st_));
            sodium_memzero(&o.st_, sizeof(o.st_));
        }
        Encryptor& operator=(Encryptor&&) = delete;
        [[nodiscard]] const SecureBuffer& header() const noexcept { return header_; }
        [[nodiscard]] SecureBuffer
        push(std::span<const uint8_t> plaintext,
             uint8_t tag = TAG_MESSAGE,
             std::span<const uint8_t> aad = {}) {
            SecureBuffer ct(plaintext.size() + MAC_BYTES);
            crypto_secretstream_xchacha20poly1305_push(
                &st_, ct.data(), nullptr,
                plaintext.data(), plaintext.size(),
                aad.empty() ? nullptr : aad.data(), aad.size(), tag);
            return ct;
        }
        [[nodiscard]] SecureBuffer
        push_final(std::span<const uint8_t> plaintext, std::span<const uint8_t> aad = {}) {
            return push(plaintext, TAG_FINAL, aad);
        }
    private:
        crypto_secretstream_xchacha20poly1305_state st_{};
        SecureBuffer header_;
    };

    class Decryptor {
    public:
        Decryptor(std::span<const uint8_t> key, std::span<const uint8_t> header) {
            if (key.size() != KEY_BYTES)     throw std::invalid_argument("SecretStream: bad key");
            if (header.size() != HEADER_BYTES) throw std::invalid_argument("SecretStream: bad header");
            if (crypto_secretstream_xchacha20poly1305_init_pull(&st_, header.data(), key.data()) != 0)
                throw std::runtime_error("SecretStream: pull init failed");
        }
        ~Decryptor() { sodium_memzero(&st_, sizeof(st_)); }  // wipe ratchet key material

        Decryptor(const Decryptor&)            = delete;
        Decryptor& operator=(const Decryptor&) = delete;
        Decryptor(Decryptor&& o) noexcept {
            std::memcpy(&st_, &o.st_, sizeof(st_));
            sodium_memzero(&o.st_, sizeof(o.st_));
        }
        Decryptor& operator=(Decryptor&&) = delete;
        struct PullResult { SecureBuffer plaintext; uint8_t tag; };
        [[nodiscard]] Result<PullResult>
        pull(std::span<const uint8_t> ciphertext, std::span<const uint8_t> aad = {}) {
            if (ciphertext.size() < MAC_BYTES)
                return Result<PullResult>::err("SecretStream: chunk too small");
            SecureBuffer pt(ciphertext.size() - MAC_BYTES);
            uint8_t tag = 0;
            unsigned long long pt_len = 0;
            const int verdict = crypto_secretstream_xchacha20poly1305_pull(
                    &st_, pt.data(), &pt_len, &tag,
                    ciphertext.data(), ciphertext.size(),
                    aad.empty() ? nullptr : aad.data(), aad.size());
            detail::ct_declassify(&verdict, sizeof verdict);
            detail::ct_declassify(&pt_len, sizeof pt_len);
            if (verdict != 0)
                return Result<PullResult>::err("SecretStream: authentication failed");
            pt.resize(static_cast<std::size_t>(pt_len));
            return Result<PullResult>::ok(PullResult{ std::move(pt), tag });
        }
    private:
        crypto_secretstream_xchacha20poly1305_state st_{};
    };
};

} // namespace crypto::symmetric
