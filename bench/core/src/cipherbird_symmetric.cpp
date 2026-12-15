/** CipherBird's C++ API: hashes, HMAC, AEADs and Argon2id. */
#include <algorithm>
#include <cipherbird/cipherbird.hpp>

#include "cipherbird_c.h"
#include "suite.hpp"

namespace bench {

namespace {

using crypto::hash::Argon2id;
using crypto::hash::Blake2b;
using crypto::hash::Blake3;
using crypto::hash::HmacSha256;
using crypto::hash::Sha256;
using crypto::hash::Sha512;
using crypto::symmetric::Aes256Gcm;
using crypto::symmetric::XChaCha20Poly1305;

constexpr const char* XCHACHA_NOTE =
    "libsodium, portable C on arm64; nonce from randombytes_buf (about 1.1 us a call on macOS) and a new output buffer per call";
constexpr const char* GCM_NOTE =
    "libsodium, ARMv8 AES instructions; nonce from randombytes_buf (about 1.1 us a call on macOS) and a new output buffer "
    "per call; Homebrew's libsodium bottle, whose AES-GCM ran 3x slower here than a -O2 source build";

void check() {
    require(Sha256::digest(ABC).value().to_hex() == SHA256_ABC, "cipherbird sha256(abc)");
    require(Sha512::digest(ABC).value().to_hex() == SHA512_ABC, "cipherbird sha512(abc)");
    auto b2 = Blake2b::compute(ABC, {}, 32);
    require(equals_hex(b2.value().data(), 32, BLAKE2B256_ABC), "cipherbird blake2b-256(abc)");
    require(Blake3::digest(ABC).value().to_hex() == BLAKE3_ABC, "cipherbird blake3(abc)");
    std::string_view msg = HMAC_TC6_MESSAGE;
    auto mac = HmacSha256::compute({reinterpret_cast<const uint8_t*>(msg.data()), msg.size()}, HMAC_TC6_KEY);
    require(equals_hex(mac.value().data(), 32, HMAC_TC6_SHA256), "cipherbird hmac-sha256 RFC 4231 case 6");
    auto key = random_bytes(32);
    auto pt = random_bytes(1000);
    auto x = XChaCha20Poly1305::encrypt(pt, key);
    auto xd = XChaCha20Poly1305::decrypt(x.value().span(), key);
    require(xd.is_ok() && std::equal(pt.begin(), pt.end(), xd.value().data()), "cipherbird xchacha20poly1305 round trip");
    require(Aes256Gcm::hardware_available(), "cipherbird aes256gcm uses the hardware path on this CPU");
    auto g = Aes256Gcm::encrypt(pt, key);
    auto gd = Aes256Gcm::decrypt(g.value().span(), key);
    require(gd.is_ok() && std::equal(pt.begin(), pt.end(), gd.value().data()), "cipherbird aes256gcm round trip");
}

void add(Cases& cases, const char* op, std::size_t size, const char* notes, std::function<void(uint64_t)> body) {
    cases.push_back({"cipherbird", CIPHERBIRD_VERSION_STRING, op, size, notes, std::move(body)});
}

}

void add_cipherbird_symmetric(Cases& cases) {
    crypto::init();
    check();
    for (std::size_t size : {std::size_t{64}, KiB, MiB}) {
        auto msg = random_bytes(size);
        add(cases, "sha256", size, "libsodium's portable C SHA-256, no ARMv8 SHA instructions",
            loop([msg] { consume(Sha256::digest(msg).value().data()); }));
        auto key = random_bytes(32);
        add(cases, "xchacha20poly1305", size, XCHACHA_NOTE,
            loop([msg, key] { consume(XChaCha20Poly1305::encrypt(msg, key).value().data()); }));
        add(cases, "aes256gcm", size, GCM_NOTE,
            loop([msg, key] { consume(Aes256Gcm::encrypt(msg, key).value().data()); }));
    }
    for (std::size_t size : {KiB, MiB}) {
        auto msg = random_bytes(size);
        add(cases, "sha512", size, "libsodium's portable C SHA-512, no ARMv8 SHA instructions",
            loop([msg] { consume(Sha512::digest(msg).value().data()); }));
        add(cases, "blake2b-256", size, "libsodium BLAKE2b; the digest is a SecureBuffer from the locked pool",
            loop([msg] { consume(Blake2b::compute(msg, {}, 32).value().data()); }));
        add(cases, "blake3-256", size, "the BLAKE3 C library behind the C++ API",
            loop([msg] { consume(Blake3::digest(msg).value().data()); }));
    }
    auto msg = random_bytes(KiB);
    auto mac_key = random_bytes(32);
    add(cases, "hmac-sha256", KiB, "libsodium HMAC; the tag is a SecureBuffer from the locked pool",
        loop([msg, mac_key] { consume(HmacSha256::compute(msg, mac_key).value().data()); }));
    auto big = random_bytes(MiB);
    auto key = random_bytes(32);
    auto sealed = Aes256Gcm::encrypt(big, key).value().release();
    add(cases, "aes256gcm-open", MiB, "libsodium AES-GCM; the 1 MiB plaintext is a SecureBuffer, locked, wiped and unlocked on every call",
        loop([sealed, key] { consume(Aes256Gcm::decrypt(sealed, key).value().data()); }));
    auto password = random_bytes(32);
    auto salt = random_bytes(16);
    std::string pw(password.begin(), password.end());
    add(cases, "argon2id", 32, "libsodium crypto_pwhash (p=1)", loop([pw, salt] {
            consume(Argon2id::derive_key(pw, salt, 32, 3, 65536ull * 1024).value().data());
        }));
}

}
