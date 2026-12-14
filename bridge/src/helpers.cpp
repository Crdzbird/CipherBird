/*
 * The definitions of the shared helpers that internal.hpp declares.
 */
#include "internal.hpp"

namespace cipherbird_bridge {

CryptoBuffer to_cbuf(std::span<const uint8_t> bytes) {
    auto* p = static_cast<uint8_t*>(std::malloc(bytes.empty() ? 1 : bytes.size()));
    if (!p) throw std::bad_alloc();
    if (!bytes.empty()) std::memcpy(p, bytes.data(), bytes.size());
    return { p, bytes.size() };
}

CryptoBuffer to_cbuf(const crypto::SecureBuffer& sb) {
    return to_cbuf(std::span<const uint8_t>(sb.data(), sb.size()));
}

CryptoBuffer to_cbuf(const crypto::PublicBuffer& pb) {
    return to_cbuf(std::span<const uint8_t>(pb.data(), pb.size()));
}

char* dup_str(const std::string& s) {
    char* p = static_cast<char*>(std::malloc(s.size() + 1));
    if (p) { std::memcpy(p, s.c_str(), s.size() + 1); }
    return p;
}

char* dup_err_cstr(const char* s) noexcept {
    std::size_t n = std::strlen(s);
    char* p = static_cast<char*>(std::malloc(n + 1));
    if (p) std::memcpy(p, s, n + 1);
    return p;
}

void set_error(char** out_error, const std::string& msg) {
    if (out_error) *out_error = dup_str(msg);
}

CryptoBufferResult ok_buf(const crypto::SecureBuffer& sb) {
    return { to_cbuf(sb), nullptr };
}

CryptoBufferResult ok_buf(const crypto::PublicBuffer& d) {
    return { to_cbuf(d), nullptr };
}

CryptoBufferResult digest_buf(size_t n) {
    auto* p = static_cast<uint8_t*>(std::malloc(n ? n : 1));
    if (!p) throw std::bad_alloc();
    return { {p, n}, nullptr };
}

CryptoBufferResult err_buf(const std::string& msg) {
    return { {nullptr, 0}, dup_str(msg) };
}

CryptoBufferResult err_buf(const char* msg) noexcept {
    return { {nullptr, 0}, dup_err_cstr(msg) };
}

CryptoBuffer null_buf() { return {nullptr, 0}; }

std::span<const uint8_t> sp(const uint8_t* p, size_t n) {
    if (!p && n != 0) throw std::invalid_argument("invalid argument: NULL pointer with a non-zero length");
    return {p, n};
}

crypto::SecureBuffer sbuf(const uint8_t* p, size_t n) {
    const auto s = sp(p, n);
    return crypto::SecureBuffer(s.data(), s.size());
}

crypto::PublicBuffer pbuf(const uint8_t* p, size_t n) {
    const auto s = sp(p, n);
    return crypto::PublicBuffer(s.data(), s.size());
}

std::span<const uint8_t> opt_sp(const uint8_t* p, size_t n) {
    return p ? sp(p, n) : std::span<const uint8_t>{};
}

crypto::SecureBuffer sb_from(const CryptoBuffer& cb) {
    if (!cb.data || cb.len == 0) return crypto::SecureBuffer{};
    return crypto::SecureBuffer(cb.data, cb.len);
}


}
