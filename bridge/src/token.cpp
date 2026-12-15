/*
 * Tokens: one API for every format (docs/TOKEN_API.md), every profile.
 *
 * Statuses: every token-dependent failure is CIPHERBIRD_E_VERIFY with one
 * fixed message; an out_cap below the required size is CIPHERBIRD_E_BUFFER
 * with the required size in *out_len and nothing else written; on every
 * other failure *out_len is 0.
 */
#include "internal.hpp"
#include "token_helpers.hpp"

namespace {

/** The format named format, or the status that refuses it: a NULL or
 *  unknown name is CIPHERBIRD_E_ARGUMENT, a format outside this profile
 *  CIPHERBIRD_E_UNAVAILABLE. */
CryptoStatus tok_find(const char* format, const tok::Format** f) noexcept {
    *f = nullptr;
    if (!format) return fail(CIPHERBIRD_E_ARGUMENT, "token: format is NULL");
    const tok::Format* found = tok::find(format);
    if (!found) return tok_rc(tok::Status::format);
    if (!found->available) return tok_rc(tok::Status::unavailable);
    *f = found;
    return CIPHERBIRD_OK;
}

}

extern "C" {

CRYPTO_API CryptoStatus cipherbird_token_formats(char* out, size_t out_cap, size_t* out_len) try {
    CL_OUT(out_len);
    const std::string j = tok::formats_json();
    if (out_cap < j.size()) {
        *out_len = j.size();
        return fail(CIPHERBIRD_E_BUFFER, "token: out_cap is too small");
    }
    if (!out) return fail(CIPHERBIRD_E_ARGUMENT, "invalid argument: out is NULL");
    std::memcpy(out, j.data(), j.size());
    *out_len = j.size();
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_token_issue_len(const char* format, size_t payload_len, size_t footer_len, size_t* out_len) try {
    CL_OUT(out_len);
    const tok::Format* f = nullptr;
    if (const CryptoStatus s = tok_find(format, &f); s != CIPHERBIRD_OK) return s;
    const size_t n = f->issue_len(payload_len, footer_len);
    if (n == 0) return fail(CIPHERBIRD_E_LIMIT, "token: payload or footer exceeds the format's maximum");
    *out_len = n;
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_token_accept_cap(const char* format, size_t token_len, size_t* out_cap) try {
    CL_OUT(out_cap);
    const tok::Format* f = nullptr;
    if (const CryptoStatus s = tok_find(format, &f); s != CIPHERBIRD_OK) return s;
    *out_cap = f->accept_cap(token_len);
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_token_keygen(const char* format,
                                      uint8_t* secret, size_t secret_cap, size_t* secret_len,
                                      uint8_t* pub, size_t pub_cap, size_t* pub_len) try {
    CL_OUT(secret_len);
    if (pub_len) *pub_len = 0;
    const tok::Format* f = nullptr;
    if (const CryptoStatus s = tok_find(format, &f); s != CIPHERBIRD_OK) return s;
    if (tok_bad(secret, secret_cap) || tok_bad(pub, pub_cap)) return tok_rc(tok::Status::argument);
    const bool local = f->purpose == tok::Purpose::local;
    const size_t need_s = local ? f->key_bytes : f->secret_key_bytes;
    const size_t need_p = local ? 0 : f->public_key_bytes;
    if (secret_cap < need_s || pub_cap < need_p) {
        *secret_len = need_s;
        if (pub_len) *pub_len = need_p;
        return fail(CIPHERBIRD_E_BUFFER, "token: key buffer is too small");
    }
    size_t a = 0, b = 0;
    const auto s = tok::keygen(format, tok_out(secret, secret_cap), a, tok_out(pub, pub_cap), b);
    if (s != tok::Status::ok) {
        for (volatile uint8_t* w = secret, * const e = secret + secret_cap; secret && w != e; ++w) *w = 0;
        return tok_rc(s);
    }
    *secret_len = a;
    if (pub_len) *pub_len = b;
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_token_issue(const char* format,
                                     uint8_t* out, size_t out_cap, size_t* out_len,
                                     const uint8_t* key, size_t key_len,
                                     const uint8_t* payload, size_t payload_len,
                                     const uint8_t* footer, size_t footer_len,
                                     const uint8_t* implicit, size_t implicit_len) try {
    CL_OUT(out_len);
    const tok::Format* f = nullptr;
    if (const CryptoStatus s = tok_find(format, &f); s != CIPHERBIRD_OK) return s;
    if (!key || tok_bad(payload, payload_len) || tok_bad(footer, footer_len) || tok_bad(implicit, implicit_len))
        return tok_rc(tok::Status::argument);
    const size_t need = f->issue_len(payload_len, footer_len);
    if (need != 0 && out_cap < need) {
        *out_len = need;
        return fail(CIPHERBIRD_E_BUFFER, "token: out_cap is too small");
    }
    if (!out) return tok_rc(tok::Status::argument);
    size_t n = 0;
    const auto s = tok::issue(format, tok_out(out, out_cap), n, tok_in(key, key_len), tok_in(payload, payload_len),
                              tok_in(footer, footer_len), tok_in(implicit, implicit_len));
    if (s != tok::Status::ok) return tok_rc(s);
    *out_len = n;
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_token_accept(const char* format,
                                      uint8_t* out, size_t out_cap, size_t* out_len,
                                      const uint8_t* token, size_t token_len,
                                      const uint8_t* key, size_t key_len,
                                      const uint8_t* expected_footer, size_t expected_footer_len,
                                      const uint8_t* implicit, size_t implicit_len) try {
    CL_OUT(out_len);
    const tok::Format* f = nullptr;
    if (const CryptoStatus s = tok_find(format, &f); s != CIPHERBIRD_OK) return s;
    if (!key || tok_bad(out, out_cap) || tok_bad(token, token_len) ||
        tok_bad(expected_footer, expected_footer_len) || tok_bad(implicit, implicit_len))
        return tok_rc(tok::Status::argument);
    const size_t cap = f->accept_cap(token_len);
    if (out_cap < cap) {
        *out_len = cap;
        return fail(CIPHERBIRD_E_BUFFER, "token: out_cap is too small");
    }
    size_t n = 0;
    const auto s = tok::accept(format, tok_out(out, out_cap), n, tok_in(token, token_len), tok_in(key, key_len),
                               tok_in(expected_footer, expected_footer_len), tok_in(implicit, implicit_len));
    if (s != tok::Status::ok) return tok_rc(s);
    *out_len = n;
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_token_peek_format(const uint8_t* token, size_t token_len,
                                              char* out, size_t out_cap,
                                              size_t* out_len) try {
    CL_OUT(out_len);
    if (tok_bad(token, token_len) || tok_bad(out, out_cap)) return tok_rc(tok::Status::argument);
    const std::string_view h = tok::peek_format(tok_in(token, token_len));
    if (h.empty()) return fail(CIPHERBIRD_E_FORMAT, "token: no <version>.<local|public> header");
    if (out_cap < h.size()) {
        *out_len = h.size();
        return fail(CIPHERBIRD_E_BUFFER, "token: out_cap is too small");
    }
    std::memcpy(out, h.data(), h.size());
    *out_len = h.size();
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_token_peek_footer(const uint8_t* token, size_t token_len,
                                           uint8_t* out, size_t out_cap, size_t* out_len) try {
    CL_OUT(out_len);
    if (tok_bad(token, token_len) || tok_bad(out, out_cap)) return tok_rc(tok::Status::argument);
    size_t n = 0;
    const auto s = tok::peek_footer(tok_in(token, token_len), tok_out(out, out_cap), n);
    if (s == tok::Status::argument) {
        *out_len = tok_footer_need(tok_in(token, token_len));
        return fail(CIPHERBIRD_E_BUFFER, "token: out_cap is too small");
    }
    if (s == tok::Status::invalid) return fail(CIPHERBIRD_E_FORMAT, "token: no header of the known shape, or the footer is not base64url");
    if (s != tok::Status::ok) return tok_rc(s);
    *out_len = n;
    return succeed();
} CL_STATUS

/* The per-format functions of 1.4.0: the generic calls with the format
 * fixed. They exist in every profile and report unavailable where the
 * format is not in it. The size calculators cannot fail and return 0 where
 * the generic call fails; they read the format table directly, so they
 * leave the thread's last error untouched. */
CRYPTO_API size_t cipherbird_paseto_v4_local_encrypt_len(size_t msg_len, size_t footer_len) {
    return tok::issue_len("v4.local", msg_len, footer_len);
}
CRYPTO_API size_t cipherbird_paseto_v4_local_decrypt_cap(size_t token_len) {
    return tok::accept_cap("v4.local", token_len);
}
CRYPTO_API CryptoStatus cipherbird_paseto_v4_local_encrypt(
    uint8_t* out, size_t out_cap, size_t* out_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* msg, size_t msg_len,
    const uint8_t* footer, size_t footer_len,
    const uint8_t* implicit, size_t implicit_len) {
    return cipherbird_token_issue("v4.local", out, out_cap, out_len, key, key_len, msg, msg_len,
                                 footer, footer_len, implicit, implicit_len);
}
CRYPTO_API CryptoStatus cipherbird_paseto_v4_local_decrypt(
    uint8_t* out, size_t out_cap, size_t* out_len,
    const uint8_t* token, size_t token_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* expected_footer, size_t expected_footer_len,
    const uint8_t* implicit, size_t implicit_len) {
    return cipherbird_token_accept("v4.local", out, out_cap, out_len, token, token_len, key, key_len,
                                  expected_footer, expected_footer_len, implicit, implicit_len);
}
CRYPTO_API size_t cipherbird_cb1_local_encrypt_len(size_t msg_len, size_t footer_len) {
    return tok::issue_len("cb1.local", msg_len, footer_len);
}
CRYPTO_API size_t cipherbird_cb1_local_decrypt_cap(size_t token_len) {
    return tok::accept_cap("cb1.local", token_len);
}
CRYPTO_API CryptoStatus cipherbird_cb1_local_encrypt(
    uint8_t* out, size_t out_cap, size_t* out_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* msg, size_t msg_len,
    const uint8_t* footer, size_t footer_len,
    const uint8_t* implicit, size_t implicit_len) {
    return cipherbird_token_issue("cb1.local", out, out_cap, out_len, key, key_len, msg, msg_len,
                                 footer, footer_len, implicit, implicit_len);
}
CRYPTO_API CryptoStatus cipherbird_cb1_local_decrypt(
    uint8_t* out, size_t out_cap, size_t* out_len,
    const uint8_t* token, size_t token_len,
    const uint8_t* key, size_t key_len,
    const uint8_t* expected_footer, size_t expected_footer_len,
    const uint8_t* implicit, size_t implicit_len) {
    return cipherbird_token_accept("cb1.local", out, out_cap, out_len, token, token_len, key, key_len,
                                  expected_footer, expected_footer_len, implicit, implicit_len);
}
CRYPTO_API size_t cipherbird_cb1_public_sign_len(size_t msg_len, size_t footer_len) {
    return tok::issue_len("cb1.public", msg_len, footer_len);
}
CRYPTO_API size_t cipherbird_cb1_public_verify_cap(size_t token_len) {
    return tok::accept_cap("cb1.public", token_len);
}
CRYPTO_API CryptoStatus cipherbird_cb1_public_sign(
    uint8_t* out, size_t out_cap, size_t* out_len,
    const uint8_t* secret_key, size_t sk_len,
    const uint8_t* msg, size_t msg_len,
    const uint8_t* footer, size_t footer_len,
    const uint8_t* implicit, size_t implicit_len) {
    return cipherbird_token_issue("cb1.public", out, out_cap, out_len, secret_key, sk_len, msg, msg_len,
                                 footer, footer_len, implicit, implicit_len);
}
CRYPTO_API CryptoStatus cipherbird_cb1_public_verify(
    uint8_t* out, size_t out_cap, size_t* out_len,
    const uint8_t* token, size_t token_len,
    const uint8_t* public_key, size_t pk_len,
    const uint8_t* expected_footer, size_t expected_footer_len,
    const uint8_t* implicit, size_t implicit_len) {
    return cipherbird_token_accept("cb1.public", out, out_cap, out_len, token, token_len, public_key, pk_len,
                                  expected_footer, expected_footer_len, implicit, implicit_len);
}

}
