/*
 * Tokens: one API for every format (docs/TOKEN_API.md), every profile.
 */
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

extern "C" {

CRYPTO_API size_t cipherbird_token_formats(char* out, size_t out_cap) try {
    const std::string j = tok::formats_json();
    if (out && out_cap >= j.size()) std::memcpy(out, j.data(), j.size());
    return j.size();
} CL_FAIL_SIZE

CRYPTO_API size_t cipherbird_token_issue_len(const char* format, size_t payload_len, size_t footer_len) try {
    return format ? tok::issue_len(format, payload_len, footer_len) : 0;
} CL_FAIL_SIZE

CRYPTO_API size_t cipherbird_token_accept_cap(const char* format, size_t token_len) try {
    return format ? tok::accept_cap(format, token_len) : 0;
} CL_FAIL_SIZE

CRYPTO_API int cipherbird_token_keygen(const char* format,
                                      uint8_t* secret, size_t secret_cap, size_t* secret_len,
                                      uint8_t* pub, size_t pub_cap, size_t* pub_len) try {
    if (secret_len) *secret_len = 0;
    if (pub_len) *pub_len = 0;
    if (!format) return CIPHERBIRD_TOKEN_ERR_ARGUMENT;
    const tok::Format* f = tok::find(format);
    if (!f) return CIPHERBIRD_TOKEN_ERR_FORMAT;
    if (!f->available) return CIPHERBIRD_TOKEN_ERR_UNAVAILABLE;
    if (!secret_len || tok_bad(secret, secret_cap) || tok_bad(pub, pub_cap)) return CIPHERBIRD_TOKEN_ERR_ARGUMENT;
    size_t a = 0, b = 0;
    const auto s = tok::keygen(format, tok_out(secret, secret_cap), a, tok_out(pub, pub_cap), b);
    if (s != tok::Status::ok) {
        for (volatile uint8_t* w = secret, * const e = secret + secret_cap; secret && w != e; ++w) *w = 0;
        return tok_rc(s);
    }
    *secret_len = a;
    if (pub_len) *pub_len = b;
    return CIPHERBIRD_TOKEN_OK;
} catch (...) {
    if (secret_len) *secret_len = 0;
    if (pub_len) *pub_len = 0;
    return CIPHERBIRD_TOKEN_ERR_INTERNAL;
}

CRYPTO_API int cipherbird_token_issue(const char* format,
                                     uint8_t* out, size_t out_cap, size_t* out_len,
                                     const uint8_t* key, size_t key_len,
                                     const uint8_t* payload, size_t payload_len,
                                     const uint8_t* footer, size_t footer_len,
                                     const uint8_t* implicit, size_t implicit_len) try {
    if (out_len) *out_len = 0;
    if (!format) return CIPHERBIRD_TOKEN_ERR_ARGUMENT;
    const tok::Format* f = tok::find(format);
    if (!f) return CIPHERBIRD_TOKEN_ERR_FORMAT;
    if (!f->available) return CIPHERBIRD_TOKEN_ERR_UNAVAILABLE;
    if (!out_len || !out || !key || tok_bad(payload, payload_len) || tok_bad(footer, footer_len) ||
        tok_bad(implicit, implicit_len))
        return CIPHERBIRD_TOKEN_ERR_ARGUMENT;
    size_t n = 0;
    const auto s = tok::issue(format, tok_out(out, out_cap), n, tok_in(key, key_len), tok_in(payload, payload_len),
                              tok_in(footer, footer_len), tok_in(implicit, implicit_len));
    *out_len = n;
    return tok_rc(s);
} catch (...) {
    if (out_len) *out_len = 0;
    return CIPHERBIRD_TOKEN_ERR_INTERNAL;
}

CRYPTO_API int cipherbird_token_accept(const char* format,
                                      uint8_t* out, size_t out_cap, size_t* out_len,
                                      const uint8_t* token, size_t token_len,
                                      const uint8_t* key, size_t key_len,
                                      const uint8_t* expected_footer, size_t expected_footer_len,
                                      const uint8_t* implicit, size_t implicit_len) try {
    if (out_len) *out_len = 0;
    if (!format) return CIPHERBIRD_TOKEN_ERR_ARGUMENT;
    const tok::Format* f = tok::find(format);
    if (!f) return CIPHERBIRD_TOKEN_ERR_FORMAT;
    if (!f->available) return CIPHERBIRD_TOKEN_ERR_UNAVAILABLE;
    if (!out_len || !key || tok_bad(out, out_cap) || tok_bad(token, token_len) ||
        tok_bad(expected_footer, expected_footer_len) || tok_bad(implicit, implicit_len))
        return CIPHERBIRD_TOKEN_ERR_ARGUMENT;
    size_t n = 0;
    const auto s = tok::accept(format, tok_out(out, out_cap), n, tok_in(token, token_len), tok_in(key, key_len),
                               tok_in(expected_footer, expected_footer_len), tok_in(implicit, implicit_len));
    *out_len = n;
    return tok_rc(s);
} catch (...) {
    if (out_len) *out_len = 0;
    return CIPHERBIRD_TOKEN_ERR_INTERNAL;
}

CRYPTO_API size_t cipherbird_token_peek_format(const uint8_t* token, size_t token_len,
                                              char* out, size_t out_cap) try {
    if (tok_bad(token, token_len) || tok_bad(out, out_cap)) return 0;
    const std::string_view h = tok::peek_format(tok_in(token, token_len));
    if (!h.empty() && out && out_cap >= h.size()) std::memcpy(out, h.data(), h.size());
    return h.size();
} CL_FAIL_SIZE

CRYPTO_API int cipherbird_token_peek_footer(const uint8_t* token, size_t token_len,
                                           uint8_t* out, size_t out_cap, size_t* out_len) try {
    if (out_len) *out_len = 0;
    if (!out_len || tok_bad(token, token_len) || tok_bad(out, out_cap)) return CIPHERBIRD_TOKEN_ERR_ARGUMENT;
    size_t n = 0;
    const auto s = tok::peek_footer(tok_in(token, token_len), tok_out(out, out_cap), n);
    *out_len = n;
    return tok_rc(s);
} catch (...) {
    if (out_len) *out_len = 0;
    return CIPHERBIRD_TOKEN_ERR_INTERNAL;
}

/* The per-format functions of 1.4.0: the generic calls with the format
 * fixed. They exist in every profile and report unavailable where the
 * format is not in it. */
CRYPTO_API size_t cipherbird_paseto_v4_local_encrypt_len(size_t msg_len, size_t footer_len) {
    return cipherbird_token_issue_len("v4.local", msg_len, footer_len);
}
CRYPTO_API size_t cipherbird_paseto_v4_local_decrypt_cap(size_t token_len) {
    return cipherbird_token_accept_cap("v4.local", token_len);
}
CRYPTO_API int cipherbird_paseto_v4_local_encrypt(
    uint8_t* out, size_t out_cap, size_t* out_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* msg, size_t msg_len,
    const uint8_t* footer, size_t footer_len,
    const uint8_t* implicit, size_t implicit_len) {
    return cipherbird_token_issue("v4.local", out, out_cap, out_len, key, key_len, msg, msg_len,
                                 footer, footer_len, implicit, implicit_len);
}
CRYPTO_API int cipherbird_paseto_v4_local_decrypt(
    uint8_t* out, size_t out_cap, size_t* out_len,
    const uint8_t* token, size_t token_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* expected_footer, size_t expected_footer_len,
    const uint8_t* implicit, size_t implicit_len) {
    return cipherbird_token_accept("v4.local", out, out_cap, out_len, token, token_len, key, key_len,
                                  expected_footer, expected_footer_len, implicit, implicit_len);
}
CRYPTO_API size_t cipherbird_cb1_local_encrypt_len(size_t msg_len, size_t footer_len) {
    return cipherbird_token_issue_len("cb1.local", msg_len, footer_len);
}
CRYPTO_API size_t cipherbird_cb1_local_decrypt_cap(size_t token_len) {
    return cipherbird_token_accept_cap("cb1.local", token_len);
}
CRYPTO_API int cipherbird_cb1_local_encrypt(
    uint8_t* out, size_t out_cap, size_t* out_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* msg, size_t msg_len,
    const uint8_t* footer, size_t footer_len,
    const uint8_t* implicit, size_t implicit_len) {
    return cipherbird_token_issue("cb1.local", out, out_cap, out_len, key, key_len, msg, msg_len,
                                 footer, footer_len, implicit, implicit_len);
}
CRYPTO_API int cipherbird_cb1_local_decrypt(
    uint8_t* out, size_t out_cap, size_t* out_len,
    const uint8_t* token, size_t token_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* expected_footer, size_t expected_footer_len,
    const uint8_t* implicit, size_t implicit_len) {
    return cipherbird_token_accept("cb1.local", out, out_cap, out_len, token, token_len, key, key_len,
                                  expected_footer, expected_footer_len, implicit, implicit_len);
}
CRYPTO_API size_t cipherbird_cb1_public_sign_len(size_t msg_len, size_t footer_len) {
    return cipherbird_token_issue_len("cb1.public", msg_len, footer_len);
}
CRYPTO_API size_t cipherbird_cb1_public_verify_cap(size_t token_len) {
    return cipherbird_token_accept_cap("cb1.public", token_len);
}
CRYPTO_API int cipherbird_cb1_public_sign(
    uint8_t* out, size_t out_cap, size_t* out_len,
    const uint8_t* secret_key, size_t sk_len,
    const uint8_t* msg, size_t msg_len,
    const uint8_t* footer, size_t footer_len,
    const uint8_t* implicit, size_t implicit_len) {
    return cipherbird_token_issue("cb1.public", out, out_cap, out_len, secret_key, sk_len, msg, msg_len,
                                 footer, footer_len, implicit, implicit_len);
}
CRYPTO_API int cipherbird_cb1_public_verify(
    uint8_t* out, size_t out_cap, size_t* out_len,
    const uint8_t* token, size_t token_len,
    const uint8_t* public_key, size_t pk_len,
    const uint8_t* expected_footer, size_t expected_footer_len,
    const uint8_t* implicit, size_t implicit_len) {
    return cipherbird_token_accept("cb1.public", out, out_cap, out_len, token, token_len, public_key, pk_len,
                                  expected_footer, expected_footer_len, implicit, implicit_len);
}

}
