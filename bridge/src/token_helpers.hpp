/*
 * The token helpers shared by token.cpp and the PASETO test-nonce entry in
 * symmetric.cpp: the Status to C return-code mapping and the span adapters.
 */
#ifndef CIPHERBIRD_BRIDGE_TOKEN_HELPERS_HPP
#define CIPHERBIRD_BRIDGE_TOKEN_HELPERS_HPP

#include "internal.hpp"
#include <cipherbird/token.hpp>

namespace {
namespace tok = crypto::token;
inline int tok_rc(tok::Status s) noexcept {
    switch (s) {
        case tok::Status::ok:          return CIPHERBIRD_TOKEN_OK;
        case tok::Status::invalid:     return CIPHERBIRD_TOKEN_ERR_INVALID;
        case tok::Status::argument:    return CIPHERBIRD_TOKEN_ERR_ARGUMENT;
        case tok::Status::internal:    return CIPHERBIRD_TOKEN_ERR_INTERNAL;
        case tok::Status::unavailable: return CIPHERBIRD_TOKEN_ERR_UNAVAILABLE;
        case tok::Status::format:      return CIPHERBIRD_TOKEN_ERR_FORMAT;
    }
    return CIPHERBIRD_TOKEN_ERR_INTERNAL;
}
inline bool tok_bad(const void* p, size_t n) noexcept { return p == nullptr && n != 0; }
inline std::span<const uint8_t> tok_in(const uint8_t* p, size_t n) noexcept {
    return n ? std::span<const uint8_t>(p, n) : std::span<const uint8_t>{};
}
inline std::span<uint8_t> tok_out(uint8_t* p, size_t n) noexcept {
    return n ? std::span<uint8_t>(p, n) : std::span<uint8_t>{};
}
}

#endif
