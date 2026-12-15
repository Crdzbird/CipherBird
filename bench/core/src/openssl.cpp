/** OpenSSL libcrypto called directly: hashes, HMAC, AEADs and Argon2id through EVP. */
#include <memory>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <sodium.h>

#include "suite.hpp"

namespace bench {

namespace {

void add(Cases& cases, const char* op, std::size_t size, const char* notes, std::function<void(uint64_t)> body) {
    cases.push_back({"openssl", OpenSSL_version(OPENSSL_VERSION_STRING), op, size, notes, std::move(body)});
}

/** One digest on a held context; out_len is passed as a parameter only for BLAKE2b. */
void digest(EVP_MD_CTX* ctx, const EVP_MD* md, std::size_t out_len, bool sized, const std::vector<uint8_t>& msg, uint8_t* out) {
    OSSL_PARAM params[] = {OSSL_PARAM_construct_size_t(OSSL_DIGEST_PARAM_SIZE, &out_len), OSSL_PARAM_construct_end()};
    unsigned int n = 0;
    require(EVP_DigestInit_ex2(ctx, md, sized ? params : nullptr) == 1 && EVP_DigestUpdate(ctx, msg.data(), msg.size()) == 1 &&
                EVP_DigestFinal_ex(ctx, out, &n) == 1 && n == out_len, "openssl digest");
}

void add_digest(Cases& cases, const char* op, const char* name, std::size_t out_len, const char* abc_hex,
                std::initializer_list<std::size_t> sizes, const char* notes) {
    std::shared_ptr<EVP_MD> md(EVP_MD_fetch(nullptr, name, nullptr), EVP_MD_free);
    std::shared_ptr<EVP_MD_CTX> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    require(md && ctx, std::string("openssl fetch ") + name);
    const bool sized = std::string(name) == "BLAKE2B-512";
    std::vector<uint8_t> out(64);
    digest(ctx.get(), md.get(), out_len, sized, ABC, out.data());
    require(equals_hex(out.data(), out_len, abc_hex), std::string("openssl ") + op + "(abc)");
    for (std::size_t size : sizes) {
        add(cases, op, size, notes, loop([=, msg = random_bytes(size)]() mutable {
                digest(ctx.get(), md.get(), out_len, sized, msg, out.data());
                consume(out.data());
            }));
    }
}

void add_hmac(Cases& cases) {
    std::shared_ptr<EVP_MAC> mac(EVP_MAC_fetch(nullptr, "HMAC", nullptr), EVP_MAC_free);
    std::shared_ptr<EVP_MAC_CTX> ctx(EVP_MAC_CTX_new(mac.get()), EVP_MAC_CTX_free);
    char sha256[] = "SHA256";
    OSSL_PARAM params[] = {OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, sha256, 0), OSSL_PARAM_construct_end()};
    require(ctx && EVP_MAC_CTX_set_params(ctx.get(), params) == 1, "openssl hmac setup");
    auto run = [ctx](const std::vector<uint8_t>& key, const uint8_t* msg, std::size_t n, uint8_t* out) {
        std::size_t len = 0;
        require(EVP_MAC_init(ctx.get(), key.data(), key.size(), nullptr) == 1 && EVP_MAC_update(ctx.get(), msg, n) == 1 &&
                    EVP_MAC_final(ctx.get(), out, &len, 32) == 1, "openssl hmac");
    };
    uint8_t out[32];
    std::string_view tc6 = HMAC_TC6_MESSAGE;
    run(HMAC_TC6_KEY, reinterpret_cast<const uint8_t*>(tc6.data()), tc6.size(), out);
    require(equals_hex(out, 32, HMAC_TC6_SHA256), "openssl hmac-sha256 RFC 4231 case 6");
    add(cases, "hmac-sha256", KiB, "held EVP_MAC_CTX, rekeyed per call",
        loop([run, key = random_bytes(32), msg = random_bytes(KiB), d = std::vector<uint8_t>(32)]() mutable {
            run(key, msg.data(), msg.size(), d.data());
            consume(d.data());
        }));
}

void add_argon2id(Cases& cases) {
    std::shared_ptr<EVP_KDF> kdf(EVP_KDF_fetch(nullptr, "ARGON2ID", nullptr), EVP_KDF_free);
    std::shared_ptr<EVP_KDF_CTX> ctx(EVP_KDF_CTX_new(kdf.get()), EVP_KDF_CTX_free);
    require(ctx != nullptr, "openssl argon2id fetch");
    auto run = [ctx](std::vector<uint8_t>& password, std::vector<uint8_t>& salt, uint8_t* out) {
        uint32_t iter = 3, memcost = 65536, lanes = 1, threads = 1;
        OSSL_PARAM params[] = {OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, password.data(), password.size()),
                               OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, salt.data(), salt.size()),
                               OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &iter),
                               OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &memcost),
                               OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &lanes),
                               OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_THREADS, &threads),
                               OSSL_PARAM_construct_end()};
        require(EVP_KDF_derive(ctx.get(), out, 32, params) == 1, "openssl argon2id");
    };
    auto password = random_bytes(32), salt = random_bytes(16);
    uint8_t ours[32], theirs[32];
    run(password, salt, ours);
    require(crypto_pwhash(theirs, 32, reinterpret_cast<const char*>(password.data()), password.size(), salt.data(), 3,
                          65536ull * 1024, crypto_pwhash_ALG_ARGON2ID13) == 0 && sodium_memcmp(ours, theirs, 32) == 0,
            "openssl argon2id equals libsodium's");
    add(cases, "argon2id", 32, "EVP_KDF ARGON2ID, one lane, one thread",
        loop([run, password, salt, out = std::vector<uint8_t>(32)]() mutable {
            run(password, salt, out.data());
            consume(out.data());
        }));
}

}

void add_openssl(Cases& cases) {
    add_digest(cases, "sha256", "SHA2-256", 32, SHA256_ABC, {64, KiB, MiB}, "held EVP_MD_CTX");
    add_digest(cases, "sha512", "SHA2-512", 64, SHA512_ABC, {KiB, MiB}, "held EVP_MD_CTX");
    add_digest(cases, "blake2b-256", "BLAKE2B-512", 32, BLAKE2B256_ABC, {KiB, MiB}, "held EVP_MD_CTX, size parameter 32");
    add_hmac(cases);
    add_openssl_aead(cases);
    add_argon2id(cases);
    add_openssl_public_key(cases);
}

}
