/**
 * The case list of the core harness and the helpers every library file
 * uses: random inputs, known-answer vectors and the correctness gate.
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <string>
#include <utility>
#include <vector>

#include "bench.h"

namespace bench {

/** One timed operation of one library, as bench/README.md names it. */
struct Case {
    std::string lib;
    std::string version;
    std::string op;
    std::size_t size;
    std::string notes;
    std::function<void(uint64_t)> body;
};

using Cases = std::vector<Case>;

inline constexpr std::size_t KiB = 1024;
inline constexpr std::size_t MiB = 1048576;

/** SHA-256("abc"), the gate every SHA-256 must pass before timing starts. */
inline constexpr const char* SHA256_ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
inline constexpr const char* SHA512_ABC =
    "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
    "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";
inline constexpr const char* BLAKE2B256_ABC = "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319";
inline constexpr const char* BLAKE3_ABC = "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85";

/** RFC 4231 test case 6: a 131-byte key of 0xaa over this message. */
inline constexpr const char* HMAC_TC6_MESSAGE = "Test Using Larger Than Block-Size Key - Hash Key First";
inline constexpr const char* HMAC_TC6_SHA256 = "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54";
inline const std::vector<uint8_t> HMAC_TC6_KEY(131, 0xaa);

/** The SHA-256 tree root of 1024 leaves of 64 zero bytes, computed with Python's hashlib. */
inline constexpr const char* MERKLE_ZERO_ROOT = "6cf04127db05441cd833107a52be852868890e4317e6a02ab47683aa75964220";

/** "abc" as bytes. */
inline const std::vector<uint8_t> ABC{'a', 'b', 'c'};

/** Fresh random bytes from libsodium's CSPRNG. */
std::vector<uint8_t> random_bytes(std::size_t n);

/** Whether the n bytes at p spell the lowercase hex string. */
bool equals_hex(const uint8_t* p, std::size_t n, const char* hex);

/** Stops the run with a message when a correctness check fails. */
inline void require(bool ok, const std::string& what) {
    if (ok) return;
    std::fprintf(stderr, "correctness check failed: %s\n", what.c_str());
    std::exit(1);
}

/** Folds one byte of a result into bench_sink. */
inline void consume(const uint8_t* p) { bench_sink = static_cast<uint8_t>(bench_sink ^ p[0]); }

/** Wraps a single operation into a body that runs it n times. */
template <class F>
std::function<void(uint64_t)> loop(F f) {
    return [f = std::move(f)](uint64_t n) mutable {
        for (uint64_t i = 0; i < n; ++i) f();
    };
}

/** Initialises CipherBird and adds its hash, MAC, AEAD and KDF cases. */
void add_cipherbird_symmetric(Cases& cases);
void add_cipherbird_asymmetric(Cases& cases);
void add_openssl(Cases& cases);
void add_openssl_aead(Cases& cases);
void add_openssl_public_key(Cases& cases);
void add_openssl_exchange(Cases& cases);
void add_libsodium(Cases& cases);
void add_libsodium_public_key(Cases& cases);
void add_liboqs(Cases& cases);
void add_blake3(Cases& cases);
void add_blst(Cases& cases);
void add_secp256k1(Cases& cases);

/** The flow-* operations: whole workflows, each library behind the same functions. */
void add_cipherbird_flows(Cases& cases);
void add_openssl_flows(Cases& cases);
void add_libsodium_flows(Cases& cases);

}
