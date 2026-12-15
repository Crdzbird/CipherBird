/** OpenSSL libcrypto called directly: ChaCha20-Poly1305 and AES-256-GCM through EVP_CIPHER. */
#include <memory>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include "suite.hpp"

namespace bench {

namespace {

using CipherCtx = std::shared_ptr<EVP_CIPHER_CTX>;

constexpr const char* SEAL_NOTE = "held EVP_CIPHER_CTX keeps the key schedule; fresh random nonce per call (RAND_bytes)";

/** A context with the key schedule set once, as a caller encrypting many messages keeps it. */
CipherCtx keyed(const char* name, const std::vector<uint8_t>& key, bool encrypt) {
    std::shared_ptr<EVP_CIPHER> cipher(EVP_CIPHER_fetch(nullptr, name, nullptr), EVP_CIPHER_free);
    CipherCtx ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    require(cipher && ctx, std::string("openssl fetch ") + name);
    int ok = encrypt ? EVP_EncryptInit_ex2(ctx.get(), cipher.get(), key.data(), nullptr, nullptr)
                     : EVP_DecryptInit_ex2(ctx.get(), cipher.get(), key.data(), nullptr, nullptr);
    require(ok == 1, std::string("openssl key setup ") + name);
    return ctx;
}

void seal(EVP_CIPHER_CTX* ctx, const uint8_t* nonce, const std::vector<uint8_t>& msg, uint8_t* out, uint8_t* tag) {
    int n = 0, f = 0;
    require(EVP_EncryptInit_ex2(ctx, nullptr, nullptr, nonce, nullptr) == 1 &&
                EVP_EncryptUpdate(ctx, out, &n, msg.data(), static_cast<int>(msg.size())) == 1 &&
                EVP_EncryptFinal_ex(ctx, out + n, &f) == 1 && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag) == 1,
            "openssl seal");
}

bool open_sealed(EVP_CIPHER_CTX* ctx, const uint8_t* nonce, const std::vector<uint8_t>& ct, uint8_t* tag, uint8_t* out) {
    int n = 0, f = 0;
    return EVP_DecryptInit_ex2(ctx, nullptr, nullptr, nonce, nullptr) == 1 &&
           EVP_DecryptUpdate(ctx, out, &n, ct.data(), static_cast<int>(ct.size())) == 1 &&
           EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, tag) == 1 && EVP_DecryptFinal_ex(ctx, out + n, &f) == 1;
}

void add_cipher(Cases& cases, const char* op, const char* name) {
    auto key = random_bytes(32), nonce = random_bytes(12), msg = random_bytes(1000);
    auto enc = keyed(name, key, true), dec = keyed(name, key, false);
    std::vector<uint8_t> ct(msg.size()), back(msg.size());
    uint8_t tag[16];
    seal(enc.get(), nonce.data(), msg, ct.data(), tag);
    require(open_sealed(dec.get(), nonce.data(), ct, tag, back.data()) && back == msg, std::string("openssl ") + op + " round trip");
    for (std::size_t size : {std::size_t{64}, KiB, MiB}) {
        cases.push_back({"openssl", OpenSSL_version(OPENSSL_VERSION_STRING), op, size, SEAL_NOTE,
                         loop([enc, nonce, msg = random_bytes(size), out = std::vector<uint8_t>(size + 16)]() mutable {
                             require(RAND_bytes(nonce.data(), 12) == 1, "openssl RAND_bytes");
                             seal(enc.get(), nonce.data(), msg, out.data(), out.data() + msg.size());
                             consume(out.data());
                         })});
    }
}

void add_gcm_open(Cases& cases) {
    auto key = random_bytes(32), nonce = random_bytes(12), msg = random_bytes(MiB);
    auto enc = keyed("AES-256-GCM", key, true), dec = keyed("AES-256-GCM", key, false);
    std::vector<uint8_t> ct(MiB), tag(16);
    seal(enc.get(), nonce.data(), msg, ct.data(), tag.data());
    cases.push_back({"openssl", OpenSSL_version(OPENSSL_VERSION_STRING), "aes256gcm-open", MiB,
                     "held EVP_CIPHER_CTX, caller-owned output buffer",
                     loop([dec, nonce, ct, tag, out = std::vector<uint8_t>(MiB)]() mutable {
                         require(open_sealed(dec.get(), nonce.data(), ct, tag.data(), out.data()), "openssl aes256gcm-open");
                         consume(out.data());
                     })});
}

}

void add_openssl_aead(Cases& cases) {
    add_cipher(cases, "chacha20poly1305-ietf", "ChaCha20-Poly1305");
    add_cipher(cases, "aes256gcm", "AES-256-GCM");
    add_gcm_open(cases);
}

}
