/*
 * The token helpers shared by token.cpp and the PASETO test-nonce entry in
 * symmetric.cpp: the Status to CryptoStatus mapping and the span adapters.
 */
#ifndef CIPHERBIRD_BRIDGE_TOKEN_HELPERS_HPP
#define CIPHERBIRD_BRIDGE_TOKEN_HELPERS_HPP

#include "internal.hpp"
#include <cipherbird/token.hpp>

namespace {
namespace tok = crypto::token;

/* The one message of every token-dependent failure, so a rejected token
 * reveals nothing about which check failed. */
inline constexpr const char* kTokenInvalid = "token: invalid token";

/** The C status of a token Status, with its message recorded: invalid is
 *  CIPHERBIRD_E_VERIFY with the one fixed message, an unknown format name
 *  CIPHERBIRD_E_ARGUMENT, a format outside the profile
 *  CIPHERBIRD_E_UNAVAILABLE. */
inline CryptoStatus tok_rc(tok::Status s) noexcept {
    switch (s) {
        case tok::Status::ok:          return succeed();
        case tok::Status::invalid:     return fail(CIPHERBIRD_E_VERIFY, kTokenInvalid);
        case tok::Status::argument:    return fail(CIPHERBIRD_E_ARGUMENT, "token: invalid argument");
        case tok::Status::internal:    return fail(CIPHERBIRD_E_INTERNAL, "token: internal error");
        case tok::Status::unavailable: return fail(CIPHERBIRD_E_UNAVAILABLE, "token: format not available in this build profile");
        case tok::Status::format:      return fail(CIPHERBIRD_E_ARGUMENT, "token: unknown format");
    }
    return fail(CIPHERBIRD_E_INTERNAL, "token: internal error");
}
inline bool tok_bad(const void* p, size_t n) noexcept { return p == nullptr && n != 0; }
inline std::span<const uint8_t> tok_in(const uint8_t* p, size_t n) noexcept {
    return n ? std::span<const uint8_t>(p, n) : std::span<const uint8_t>{};
}
inline std::span<uint8_t> tok_out(uint8_t* p, size_t n) noexcept {
    return n ? std::span<uint8_t>(p, n) : std::span<uint8_t>{};
}

/** The bytes tok::peek_footer needs to decode the footer of token (0 when
 *  the token has no header of the known shape or no footer); the same
 *  arithmetic as tok::peek_footer, so a too-small out can report the size. */
inline size_t tok_footer_need(std::span<const uint8_t> token) noexcept {
    const std::string_view h = tok::detail::header_of(token);
    if (h.empty()) return 0;
    const std::size_t start = h.size() + 1;
    const uint8_t* rest = token.data() + start;
    const std::size_t rest_len = token.size() - start;
    const void* dot = rest_len ? std::memchr(rest, '.', rest_len) : nullptr;
    if (!dot) return 0;
    const uint8_t* f = static_cast<const uint8_t*>(dot) + 1;
    const std::size_t f_len = static_cast<std::size_t>(token.data() + token.size() - f);
    const std::size_t rem = f_len % 4;
    return f_len / 4 * 3 + (rem == 0 ? 0 : rem - 1);
}
}

#endif
