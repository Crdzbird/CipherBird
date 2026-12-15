/**
 * libsodium called directly. CipherBird's hashes, XChaCha20, AES-GCM,
 * Ed25519, X25519 and Argon2id are this same code, so these rows show the
 * cost of CipherBird's C++ wrapper.
 */
#include <algorithm>
#include <cstring>
#include <sodium.h>

#include "suite.hpp"

namespace bench {

namespace {

constexpr const char* AEAD_NOTE =
    "portable C on arm64; nonce from randombytes_buf per call (about 1.1 us on macOS), caller-owned output buffer";
constexpr const char* GCM_NOTE =
    "ARMv8 AES instructions; nonce from randombytes_buf per call (about 1.1 us on macOS), caller-owned output buffer; "
    "Homebrew's bottle, whose AES-GCM ran 3x slower here than a -O2 source build";

void add(Cases& cases, const char* op, std::size_t size, const char* notes, std::function<void(uint64_t)> body) {
    cases.push_back({"libsodium", sodium_version_string(), op, size, notes, std::move(body)});
}

void check() {
    uint8_t d[64];
    crypto_hash_sha256(d, ABC.data(), ABC.size());
    require(equals_hex(d, 32, SHA256_ABC), "libsodium sha256(abc)");
    crypto_hash_sha512(d, ABC.data(), ABC.size());
    require(equals_hex(d, 64, SHA512_ABC), "libsodium sha512(abc)");
    crypto_generichash(d, 32, ABC.data(), ABC.size(), nullptr, 0);
    require(equals_hex(d, 32, BLAKE2B256_ABC), "libsodium blake2b-256(abc)");
    crypto_auth_hmacsha256_state st;
    crypto_auth_hmacsha256_init(&st, HMAC_TC6_KEY.data(), HMAC_TC6_KEY.size());
    crypto_auth_hmacsha256_update(&st, reinterpret_cast<const uint8_t*>(HMAC_TC6_MESSAGE), std::strlen(HMAC_TC6_MESSAGE));
    crypto_auth_hmacsha256_final(&st, d);
    require(equals_hex(d, 32, HMAC_TC6_SHA256), "libsodium hmac-sha256 RFC 4231 case 6");
    require(crypto_aead_aes256gcm_is_available() == 1, "libsodium aes256gcm is available on this CPU");
    uint8_t pk[32], sk[64], sig[64];
    crypto_sign_keypair(pk, sk);
    crypto_sign_detached(sig, nullptr, ABC.data(), ABC.size(), sk);
    require(crypto_sign_verify_detached(sig, ABC.data(), ABC.size(), pk) == 0, "libsodium ed25519 verifies");
    std::vector<uint8_t> kpk(crypto_kem_mlkem768_PUBLICKEYBYTES), ksk(crypto_kem_mlkem768_SECRETKEYBYTES);
    std::vector<uint8_t> ct(crypto_kem_mlkem768_CIPHERTEXTBYTES);
    uint8_t s1[32], s2[32];
    crypto_kem_mlkem768_keypair(kpk.data(), ksk.data());
    require(crypto_kem_mlkem768_enc(ct.data(), s1, kpk.data()) == 0 && crypto_kem_mlkem768_dec(s2, ct.data(), ksk.data()) == 0 &&
                std::memcmp(s1, s2, 32) == 0, "libsodium ml-kem-768 sides agree");
}

using Aead = int (*)(unsigned char*, unsigned long long*, const unsigned char*, unsigned long long, const unsigned char*,
                     unsigned long long, const unsigned char*, const unsigned char*, const unsigned char*);
using AeadOpen = int (*)(unsigned char*, unsigned long long*, unsigned char*, const unsigned char*, unsigned long long,
                         const unsigned char*, unsigned long long, const unsigned char*, const unsigned char*);

void add_aead(Cases& cases, const char* op, const char* notes, Aead seal, AeadOpen open, std::size_t nonce_len) {
    auto key = random_bytes(32);
    std::vector<uint8_t> nonce(nonce_len), out(1000 + 16), back(1000);
    auto pt = random_bytes(1000);
    unsigned long long n = 0;
    seal(out.data(), &n, pt.data(), pt.size(), nullptr, 0, nullptr, nonce.data(), key.data());
    require(open(back.data(), &n, nullptr, out.data(), out.size(), nullptr, 0, nonce.data(), key.data()) == 0 && back == pt,
            std::string("libsodium ") + op + " round trip");
    for (std::size_t size : {std::size_t{64}, KiB, MiB}) {
        auto msg = random_bytes(size);
        add(cases, op, size, notes, loop([=, ct = std::vector<uint8_t>(size + 16)]() mutable {
                randombytes_buf(nonce.data(), nonce.size());
                seal(ct.data(), nullptr, msg.data(), msg.size(), nullptr, 0, nullptr, nonce.data(), key.data());
                consume(ct.data());
            }));
    }
}

void add_hashes(Cases& cases) {
    for (std::size_t size : {std::size_t{64}, KiB, MiB}) {
        auto msg = random_bytes(size);
        add(cases, "sha256", size, "portable C, no ARMv8 SHA instructions", loop([msg, d = std::vector<uint8_t>(32)]() mutable {
                crypto_hash_sha256(d.data(), msg.data(), msg.size());
                consume(d.data());
            }));
    }
    for (std::size_t size : {KiB, MiB}) {
        auto msg = random_bytes(size);
        add(cases, "sha512", size, "portable C, no ARMv8 SHA instructions", loop([msg, d = std::vector<uint8_t>(64)]() mutable {
                crypto_hash_sha512(d.data(), msg.data(), msg.size());
                consume(d.data());
            }));
        add(cases, "blake2b-256", size, "", loop([msg, d = std::vector<uint8_t>(32)]() mutable {
                crypto_generichash(d.data(), 32, msg.data(), msg.size(), nullptr, 0);
                consume(d.data());
            }));
    }
    auto msg = random_bytes(KiB);
    auto key = random_bytes(32);
    add(cases, "hmac-sha256", KiB, "crypto_auth_hmacsha256 one-shot", loop([msg, key, d = std::vector<uint8_t>(32)]() mutable {
            crypto_auth_hmacsha256(d.data(), msg.data(), msg.size(), key.data());
            consume(d.data());
        }));
}

void add_gcm_open(Cases& cases) {
    auto key = random_bytes(32), nonce = random_bytes(crypto_aead_aes256gcm_NPUBBYTES), msg = random_bytes(MiB);
    std::vector<uint8_t> ct(MiB + 16);
    crypto_aead_aes256gcm_encrypt(ct.data(), nullptr, msg.data(), msg.size(), nullptr, 0, nullptr, nonce.data(), key.data());
    add(cases, "aes256gcm-open", MiB, "caller-owned output buffer; Homebrew's bottle (see aes256gcm)", loop([=, pt = std::vector<uint8_t>(MiB)]() mutable {
            require(crypto_aead_aes256gcm_decrypt(pt.data(), nullptr, nullptr, ct.data(), ct.size(), nullptr, 0, nonce.data(),
                                                  key.data()) == 0, "libsodium aes256gcm-open");
            consume(pt.data());
        }));
}

}

void add_libsodium(Cases& cases) {
    check();
    add_hashes(cases);
    add_aead(cases, "chacha20poly1305-ietf", AEAD_NOTE, crypto_aead_chacha20poly1305_ietf_encrypt,
             crypto_aead_chacha20poly1305_ietf_decrypt, crypto_aead_chacha20poly1305_ietf_NPUBBYTES);
    add_aead(cases, "xchacha20poly1305", AEAD_NOTE, crypto_aead_xchacha20poly1305_ietf_encrypt,
             crypto_aead_xchacha20poly1305_ietf_decrypt, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
    add_aead(cases, "aes256gcm", GCM_NOTE, crypto_aead_aes256gcm_encrypt, crypto_aead_aes256gcm_decrypt,
             crypto_aead_aes256gcm_NPUBBYTES);
    add_gcm_open(cases);
    add_libsodium_public_key(cases);
}

}
