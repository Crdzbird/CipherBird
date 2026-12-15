/*
 * The v4 status model: the calling thread's last error message, the status
 * names, and the classification of the C++ layer's error messages into
 * status codes (docs/ABI_V4.md).
 */
#include "internal.hpp"

#include <cctype>
#include <string_view>

namespace {

constexpr std::size_t kMessageBytes = 256;
thread_local char g_last_error[kMessageBytes] = {0};

struct Rule {
    CryptoStatus status;
    std::string_view key;
};

/* The first rule whose key occurs in the lowercased message decides its
 * status. Order matters: a verification failure is checked before the
 * argument words its message may also contain. "version" must start a word,
 * so "conversion" does not match. */
constexpr Rule kRules[] = {
    { CIPHERBIRD_E_UNAVAILABLE, "not available" },
    { CIPHERBIRD_E_UNAVAILABLE, "unavailable" },
    { CIPHERBIRD_E_UNAVAILABLE, "not compiled" },
    { CIPHERBIRD_E_UNAVAILABLE, "not enabled" },
    { CIPHERBIRD_E_UNAVAILABLE, "not supported" },
    { CIPHERBIRD_E_UNAVAILABLE, "unsupported format" },
    { CIPHERBIRD_E_UNAVAILABLE, "requires openssl" },
    { CIPHERBIRD_E_UNAVAILABLE, "no authencap" },
    { CIPHERBIRD_E_UNAVAILABLE, "no authdecap" },
    { CIPHERBIRD_E_UNAVAILABLE, "not in this build" },
    { CIPHERBIRD_E_UNAVAILABLE, "not implemented" },
    { CIPHERBIRD_E_UNAVAILABLE, "need liboqs" },
    { CIPHERBIRD_E_NOMEM, "out of memory" },
    { CIPHERBIRD_E_VERIFY, "verification failed" },
    { CIPHERBIRD_E_VERIFY, "verify failed" },
    { CIPHERBIRD_E_VERIFY, "authentication failed" },
    { CIPHERBIRD_E_VERIFY, "decryption failed" },
    { CIPHERBIRD_E_VERIFY, "decrypt failed" },
    { CIPHERBIRD_E_VERIFY, "invalid signature" },
    { CIPHERBIRD_E_VERIFY, "bad signature" },
    { CIPHERBIRD_E_VERIFY, "tag mismatch" },
    { CIPHERBIRD_E_VERIFY, "mac mismatch" },
    { CIPHERBIRD_E_VERIFY, "wrong passphrase" },
    { CIPHERBIRD_E_VERIFY, "wrong password" },
    { CIPHERBIRD_E_VERIFY, "wrong key" },
    { CIPHERBIRD_E_VERIFY, "bad factor" },
    { CIPHERBIRD_E_VERIFY, "bad password" },
    { CIPHERBIRD_E_VERIFY, "commitment mismatch" },
    { CIPHERBIRD_E_VERIFY, "integrity check failed" },
    { CIPHERBIRD_E_VERIFY, "auth failed" },
    { CIPHERBIRD_E_VERIFY, "(auth)" },
    { CIPHERBIRD_E_VERIFY, "unlock failed" },
    { CIPHERBIRD_E_VERIFY, "not addressed" },
    { CIPHERBIRD_E_VERIFY, "rejected" },
    { CIPHERBIRD_E_VERIFY, "invalid token" },
    { CIPHERBIRD_E_VERIFY, "invalid proof" },
    { CIPHERBIRD_E_VERIFY, "proof invalid" },
    { CIPHERBIRD_E_VERIFY, "proof failed" },
    { CIPHERBIRD_E_VERIFY, "signature invalid" },
    { CIPHERBIRD_E_VERIFY, "not the expected" },
    { CIPHERBIRD_E_IO, "unreadable" },
    { CIPHERBIRD_E_IO, "write error" },
    { CIPHERBIRD_E_IO, "read error" },
    { CIPHERBIRD_E_IO, "cannot read" },
    { CIPHERBIRD_E_IO, "cannot write" },
    { CIPHERBIRD_E_IO, "cannot open '" },
    { CIPHERBIRD_E_IO, "cannot open the file" },
    { CIPHERBIRD_E_IO, "cannot stat" },
    { CIPHERBIRD_E_IO, "file not found" },
    { CIPHERBIRD_E_IO, "failed to open" },
    { CIPHERBIRD_E_IO, "failed to read" },
    { CIPHERBIRD_E_IO, "failed to write" },
    { CIPHERBIRD_E_IO, "no such file" },
    { CIPHERBIRD_E_IO, "could not open" },
    { CIPHERBIRD_E_IO, "file error" },
    { CIPHERBIRD_E_ARGUMENT, "invalid argument" },
    { CIPHERBIRD_E_ARGUMENT, "null" },
    { CIPHERBIRD_E_ARGUMENT, "must be" },
    { CIPHERBIRD_E_ARGUMENT, "must not" },
    { CIPHERBIRD_E_ARGUMENT, "bad slot index" },
    { CIPHERBIRD_E_ARGUMENT, "not a hardware slot" },
    { CIPHERBIRD_E_ARGUMENT, "out of range" },
    { CIPHERBIRD_E_ARGUMENT, "out of nyquist" },
    { CIPHERBIRD_E_ARGUMENT, "outside policy" },
    { CIPHERBIRD_E_ARGUMENT, "not approved" },
    { CIPHERBIRD_E_ARGUMENT, "duplicate" },
    { CIPHERBIRD_E_ARGUMENT, "require 1" },
    { CIPHERBIRD_E_ARGUMENT, "does not match the mode" },
    { CIPHERBIRD_E_ARGUMENT, "expected a" },
    { CIPHERBIRD_E_ARGUMENT, "expected 5" },
    { CIPHERBIRD_E_ARGUMENT, "wrong size" },
    { CIPHERBIRD_E_ARGUMENT, "no shares" },
    { CIPHERBIRD_E_ARGUMENT, "no commitments" },
    { CIPHERBIRD_E_ARGUMENT, "no files" },
    { CIPHERBIRD_E_ARGUMENT, "nothing to" },
    { CIPHERBIRD_E_ARGUMENT, "no signatures" },
    { CIPHERBIRD_E_ARGUMENT, "needs argon2id" },
    { CIPHERBIRD_E_STATE, "not finished" },
    { CIPHERBIRD_E_STATE, "already" },
    { CIPHERBIRD_E_STATE, "not initialised" },
    { CIPHERBIRD_E_STATE, "not initialized" },
    { CIPHERBIRD_E_STATE, "locked" },
    { CIPHERBIRD_E_STATE, "consumed" },
    { CIPHERBIRD_E_STATE, "finalized" },
    { CIPHERBIRD_E_STATE, "finalised" },
    { CIPHERBIRD_E_STATE, "export-only" },
    { CIPHERBIRD_E_STATE, "not unlocked" },
    { CIPHERBIRD_E_STATE, "not split" },
    { CIPHERBIRD_E_STATE, "first" },
    { CIPHERBIRD_E_STATE, "turn to" },
    { CIPHERBIRD_E_STATE, "not yet known" },
    { CIPHERBIRD_E_STATE, "not keyed" },
    { CIPHERBIRD_E_STATE, "not ready" },
    { CIPHERBIRD_E_STATE, "reserved nonce" },
    { CIPHERBIRD_E_STATE, "bad client state" },
    { CIPHERBIRD_E_STATE, "bad server state" },
    { CIPHERBIRD_E_LIMIT, "too large" },
    { CIPHERBIRD_E_LIMIT, "exceeds" },
    { CIPHERBIRD_E_LIMIT, "exhausted" },
    { CIPHERBIRD_E_LIMIT, "limit" },
    { CIPHERBIRD_E_LIMIT, "capacity" },
    { CIPHERBIRD_E_LIMIT, "too many" },
    { CIPHERBIRD_E_LIMIT, "overflow" },
    { CIPHERBIRD_E_FORMAT, "truncated" },
    { CIPHERBIRD_E_FORMAT, "too short" },
    { CIPHERBIRD_E_FORMAT, "too small" },
    { CIPHERBIRD_E_FORMAT, "malformed" },
    { CIPHERBIRD_E_FORMAT, "corrupt" },
    { CIPHERBIRD_E_FORMAT, "magic" },
    { CIPHERBIRD_E_FORMAT, "version" },
    { CIPHERBIRD_E_FORMAT, "missing" },
    { CIPHERBIRD_E_FORMAT, "encoding" },
    { CIPHERBIRD_E_FORMAT, "not in g1" },
    { CIPHERBIRD_E_FORMAT, "not in g2" },
    { CIPHERBIRD_E_FORMAT, "not on the curve" },
    { CIPHERBIRD_E_FORMAT, "invalid point" },
    { CIPHERBIRD_E_FORMAT, "low-order point" },
    { CIPHERBIRD_E_FORMAT, "inconsistent" },
    { CIPHERBIRD_E_FORMAT, "unexpected" },
    { CIPHERBIRD_E_FORMAT, "trailing" },
    { CIPHERBIRD_E_FORMAT, "wrong suite" },
    { CIPHERBIRD_E_FORMAT, "unknown suite" },
    { CIPHERBIRD_E_FORMAT, "mismatch" },
    { CIPHERBIRD_E_FORMAT, "header" },
    { CIPHERBIRD_E_FORMAT, "segment" },
    { CIPHERBIRD_E_FORMAT, "chunk" },
    { CIPHERBIRD_E_FORMAT, "frame" },
    { CIPHERBIRD_E_FORMAT, "declares" },
    { CIPHERBIRD_E_FORMAT, "base64" },
    { CIPHERBIRD_E_FORMAT, "parse" },
    { CIPHERBIRD_E_FORMAT, "decode" },
    { CIPHERBIRD_E_FORMAT, "not a " },
    { CIPHERBIRD_E_FORMAT, "not an " },
    { CIPHERBIRD_E_FORMAT, "no padding" },
    { CIPHERBIRD_E_FORMAT, "not riff" },
    { CIPHERBIRD_E_FORMAT, "not crvf" },
    { CIPHERBIRD_E_FORMAT, "no sos" },
    { CIPHERBIRD_E_FORMAT, "no image data" },
    { CIPHERBIRD_E_FORMAT, "no steganographic" },
    { CIPHERBIRD_E_FORMAT, "ends before" },
    { CIPHERBIRD_E_FORMAT, " is not " },
    { CIPHERBIRD_E_FORMAT, "bad " },
    { CIPHERBIRD_E_ARGUMENT, "invalid" },
    { CIPHERBIRD_E_ARGUMENT, "length" },
    { CIPHERBIRD_E_ARGUMENT, "at least" },
    { CIPHERBIRD_E_ARGUMENT, "at most" },
    { CIPHERBIRD_E_ARGUMENT, "required" },
    { CIPHERBIRD_E_ARGUMENT, "unknown" },
    { CIPHERBIRD_E_ARGUMENT, "empty" },
    { CIPHERBIRD_E_ARGUMENT, "only" },
    { CIPHERBIRD_E_ARGUMENT, "bytes" },
    { CIPHERBIRD_E_ARGUMENT, "zero" },
    { CIPHERBIRD_E_ARGUMENT, "dimensions" },
    { CIPHERBIRD_E_ARGUMENT, "unsupported" },
};

bool has_word_start(std::string_view text, std::string_view key) noexcept {
    for (std::size_t at = text.find(key); at != std::string_view::npos; at = text.find(key, at + 1)) {
        if (at == 0 || !std::isalpha(static_cast<unsigned char>(text[at - 1]))) return true;
    }
    return false;
}

}

namespace cipherbird_bridge {

CryptoStatus classify(std::string_view message) noexcept {
    char lower[kMessageBytes];
    const std::size_t n = message.size() < kMessageBytes ? message.size() : kMessageBytes - 1;
    for (std::size_t i = 0; i < n; ++i)
        lower[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(message[i])));
    const std::string_view text(lower, n);
    for (const Rule& r : kRules) {
        const bool hit = r.key == "version" ? has_word_start(text, r.key)
                                             : text.find(r.key) != std::string_view::npos;
        if (hit) return r.status;
    }
    return CIPHERBIRD_E_FAILED;
}

CryptoStatus fail(CryptoStatus status, std::string_view message) noexcept {
    std::size_t w = 0;
    for (std::size_t i = 0; i < message.size() && w + 1 < kMessageBytes; ++i) {
        const auto c = static_cast<unsigned char>(message[i]);
        if (c == 0xE2 && i + 2 < message.size()
            && static_cast<unsigned char>(message[i + 1]) == 0x80) {
            g_last_error[w++] = '-';
            i += 2;
        } else if (c >= 0x20 && c < 0x7F) {
            g_last_error[w++] = static_cast<char>(c);
        }
    }
    g_last_error[w] = 0;
    return status;
}

CryptoStatus fail_from(std::string_view message) noexcept {
    return fail(classify(message), message);
}

CryptoStatus succeed() noexcept {
    g_last_error[0] = 0;
    return CIPHERBIRD_OK;
}

}

extern "C" {

CRYPTO_API const char* cipherbird_last_error(void) {
    return g_last_error;
}

CRYPTO_API const char* cipherbird_status_name(CryptoStatus status) {
    switch (status) {
    case CIPHERBIRD_OK: return "CIPHERBIRD_OK";
    case CIPHERBIRD_E_ARGUMENT: return "CIPHERBIRD_E_ARGUMENT";
    case CIPHERBIRD_E_VERIFY: return "CIPHERBIRD_E_VERIFY";
    case CIPHERBIRD_E_FORMAT: return "CIPHERBIRD_E_FORMAT";
    case CIPHERBIRD_E_UNAVAILABLE: return "CIPHERBIRD_E_UNAVAILABLE";
    case CIPHERBIRD_E_NOMEM: return "CIPHERBIRD_E_NOMEM";
    case CIPHERBIRD_E_BUFFER: return "CIPHERBIRD_E_BUFFER";
    case CIPHERBIRD_E_STATE: return "CIPHERBIRD_E_STATE";
    case CIPHERBIRD_E_IO: return "CIPHERBIRD_E_IO";
    case CIPHERBIRD_E_LIMIT: return "CIPHERBIRD_E_LIMIT";
    case CIPHERBIRD_E_FAILED: return "CIPHERBIRD_E_FAILED";
    case CIPHERBIRD_E_INTERNAL: return "CIPHERBIRD_E_INTERNAL";
    default: return "CIPHERBIRD_E_UNKNOWN";
    }
}

}
