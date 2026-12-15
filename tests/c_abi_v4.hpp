#pragma once
/**
 * c_abi_v4.hpp: small helpers for tests of the v4 C ABI.
 *
 * Every fallible C function returns a CryptoStatus and writes its result
 * through an out-parameter; these helpers keep the tests short. The
 * CHECK_STATUS and REQUIRE_STATUS macros need test_framework.hpp.
 */

#include "../bridge/cipherbird_c.h"

#include <cstdint>
#include <cstdio>
#include <stdexcept>
#include <string>
#include <vector>

namespace v4 {

/// True when the buffer is {NULL, 0}, as every failed call leaves its out.
inline bool zeroed(const CryptoBuffer& b) { return b.data == nullptr && b.len == 0; }

/// True when cipherbird_last_error() holds a message.
inline bool has_error() { return cipherbird_last_error()[0] != '\0'; }

/// Copies the buffer into a vector and frees it.
inline std::vector<uint8_t> take(CryptoBuffer& b) {
    std::vector<uint8_t> v(b.data, b.data + b.len);
    cipherbird_buffer_free(&b);
    return v;
}

/// The bytes of a call that must succeed: throws with the status name and
/// the last error when st is not CIPHERBIRD_OK.
inline std::vector<uint8_t> take_ok(CryptoStatus st, CryptoBuffer& b) {
    if (st != CIPHERBIRD_OK) {
        cipherbird_buffer_free(&b);
        throw std::runtime_error(std::string("C ABI error: ") + cipherbird_status_name(st) + ": " +
                                 cipherbird_last_error());
    }
    return take(b);
}

/// Owns a CryptoBuffer and frees it when it goes out of scope.
struct Buf {
    CryptoBuffer b{ nullptr, 0 };
    Buf() = default;
    Buf(const Buf&) = delete;
    Buf& operator=(const Buf&) = delete;
    ~Buf() { cipherbird_buffer_free(&b); }
    /// The out-parameter for a call; frees whatever it held before.
    CryptoBuffer* out() {
        cipherbird_buffer_free(&b);
        return &b;
    }
    const uint8_t* data() const { return b.data; }
    size_t size() const { return b.len; }
    std::vector<uint8_t> vec() const { return std::vector<uint8_t>(b.data, b.data + b.len); }
};

}

#define CHECK_STATUS(expr, want) do { \
    const CryptoStatus _st_got = (expr); \
    const CryptoStatus _st_want = (want); \
    if (_st_got != _st_want) { \
        _FAIL_AT(#expr, __FILE__, __LINE__); \
        std::printf("        got %s, want %s: %s\n", cipherbird_status_name(_st_got), \
                    cipherbird_status_name(_st_want), cipherbird_last_error()); \
    } \
} while (0)

#define REQUIRE_STATUS(expr, want) do { \
    const CryptoStatus _st_got = (expr); \
    const CryptoStatus _st_want = (want); \
    if (_st_got != _st_want) { \
        _FAIL_AT(#expr, __FILE__, __LINE__); \
        std::printf("        got %s, want %s: %s\n", cipherbird_status_name(_st_got), \
                    cipherbird_status_name(_st_want), cipherbird_last_error()); \
        ::test::g_state.abort_ = true; \
        return; \
    } \
} while (0)
