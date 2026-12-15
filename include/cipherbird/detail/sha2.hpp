#pragma once
/// SHA-256, SHA-512 and their HMACs for every module of the library.
///
/// With libcrypto present the compression functions are OpenSSL's, which pick
/// the SHA-2 instructions of the CPU at run time (ARMv8, x86 SHA-NI, AVX2);
/// libsodium's are portable C and several times slower there. The calls are
/// the direct SHA256_Init, _Update and _Final, not EVP: they take no lock,
/// fetch nothing and allocate nothing, so they are outside the hazards that
/// openssl_threads.hpp describes and need no OpensslCall. OpenSSL 3 marks
/// them deprecated in favour of EVP but keeps them.
///
/// Without libcrypto, on the web (whose libcrypto has no assembly) and with
/// an OpenSSL built without its deprecated API, libsodium does the work.
/// Every state is wiped when it goes out of scope.

#include <sodium.h>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>

#if defined(CIPHERBIRD_HAS_OPENSSL) && !defined(__EMSCRIPTEN__)
#include <openssl/sha.h>
#ifndef OPENSSL_NO_DEPRECATED_3_0
#define CIPHERBIRD_SHA2_OPENSSL 1
#endif
#endif

#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#elif defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4996)
#endif

namespace crypto::detail {

struct Sha256Core {
    static constexpr std::size_t BYTES = 32;
    static constexpr std::size_t BLOCK = 64;
#ifdef CIPHERBIRD_SHA2_OPENSSL
    using State = SHA256_CTX;
    static void init(State& s) noexcept { SHA256_Init(&s); }
    static void update(State& s, const uint8_t* p, std::size_t n) noexcept { SHA256_Update(&s, p, n); }
    static void final(State& s, uint8_t* out) noexcept { SHA256_Final(out, &s); }
#else
    using State = crypto_hash_sha256_state;
    static void init(State& s) noexcept { crypto_hash_sha256_init(&s); }
    static void update(State& s, const uint8_t* p, std::size_t n) noexcept { crypto_hash_sha256_update(&s, p, n); }
    static void final(State& s, uint8_t* out) noexcept { crypto_hash_sha256_final(&s, out); }
#endif
};

struct Sha512Core {
    static constexpr std::size_t BYTES = 64;
    static constexpr std::size_t BLOCK = 128;
#ifdef CIPHERBIRD_SHA2_OPENSSL
    using State = SHA512_CTX;
    static void init(State& s) noexcept { SHA512_Init(&s); }
    static void update(State& s, const uint8_t* p, std::size_t n) noexcept { SHA512_Update(&s, p, n); }
    static void final(State& s, uint8_t* out) noexcept { SHA512_Final(out, &s); }
#else
    using State = crypto_hash_sha512_state;
    static void init(State& s) noexcept { crypto_hash_sha512_init(&s); }
    static void update(State& s, const uint8_t* p, std::size_t n) noexcept { crypto_hash_sha512_update(&s, p, n); }
    static void final(State& s, uint8_t* out) noexcept { crypto_hash_sha512_final(&s, out); }
#endif
};

/// An incremental hash. final() may be called once.
template <class Core>
class Sha2 {
public:
    static constexpr std::size_t BYTES = Core::BYTES;
    Sha2() noexcept { Core::init(state_); }
    Sha2(const Sha2&) = default;
    Sha2& operator=(const Sha2&) = default;
    ~Sha2() { sodium_memzero(&state_, sizeof state_); }

    void update(std::span<const uint8_t> data) noexcept {
        if (!data.empty()) Core::update(state_, data.data(), data.size());
    }
    /// Writes BYTES bytes.
    void final(uint8_t* out) noexcept { Core::final(state_, out); }

private:
    typename Core::State state_;
};

/// HMAC (RFC 2104) with a key of any length. final() may be called once.
template <class Core>
class HmacSha2 {
public:
    static constexpr std::size_t BYTES = Core::BYTES;

    explicit HmacSha2(std::span<const uint8_t> key) noexcept {
        uint8_t pad[Core::BLOCK] = {};
        if (key.size() > Core::BLOCK) {
            Sha2<Core> h;
            h.update(key);
            h.final(pad);
        } else if (!key.empty()) {
            std::memcpy(pad, key.data(), key.size());
        }
        for (uint8_t& b : pad) b ^= 0x36;
        inner_.update(pad);
        for (uint8_t& b : pad) b ^= 0x36 ^ 0x5c;
        outer_.update(pad);
        sodium_memzero(pad, sizeof pad);
    }

    void update(std::span<const uint8_t> data) noexcept { inner_.update(data); }

    /// Writes BYTES bytes.
    void final(uint8_t* out) noexcept {
        uint8_t digest[BYTES];
        inner_.final(digest);
        outer_.update(digest);
        outer_.final(out);
        sodium_memzero(digest, sizeof digest);
    }

private:
    Sha2<Core> inner_, outer_;
};

using Sha256State     = Sha2<Sha256Core>;
using Sha512State     = Sha2<Sha512Core>;
using HmacSha256State = HmacSha2<Sha256Core>;
using HmacSha512State = HmacSha2<Sha512Core>;

/// Writes the 32-byte SHA-256 of `data`.
inline void sha256(uint8_t* out, std::span<const uint8_t> data) noexcept {
    Sha256State h;
    h.update(data);
    h.final(out);
}

/// Writes the 64-byte SHA-512 of `data`.
inline void sha512(uint8_t* out, std::span<const uint8_t> data) noexcept {
    Sha512State h;
    h.update(data);
    h.final(out);
}

}

#if defined(__GNUC__)
#pragma GCC diagnostic pop
#elif defined(_MSC_VER)
#pragma warning(pop)
#endif
