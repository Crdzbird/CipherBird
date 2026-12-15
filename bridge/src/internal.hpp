/*
 * Internal to the C ABI bridge (bridge/src): the helpers every translation
 * unit shares, and the exception-isolation fallbacks.
 *
 * Boundary contract: no C++ exception may cross the extern "C" boundary,
 * which is undefined behaviour in the host runtime (Dart, Go, Node, ...).
 * Every entry point that can allocate is a function-try-block whose catch
 * clause is CL_STATUS, which turns each exception into a status through
 * fail(), a noexcept call that copies the message into a thread-local
 * buffer. A NULL pointer with a non-zero length is CIPHERBIRD_E_ARGUMENT, a
 * failed allocation CIPHERBIRD_E_NOMEM, and every out-parameter is zeroed
 * on entry (CL_OUT), so a failure leaves nothing to free.
 *
 * The helpers are defined once, in helpers.cpp, in the cipherbird_bridge
 * namespace; the shared and framework engines keep them hidden behind their
 * export lists, so every engine still exports only the C ABI.
 */
#ifndef CIPHERBIRD_BRIDGE_INTERNAL_HPP
#define CIPHERBIRD_BRIDGE_INTERNAL_HPP

/* A shared build exports the C ABI. The objects of a static archive are
 * compiled with CIPHERBIRD_STATIC, so on Windows they carry no dllexport and
 * a DLL that links the archive does not re-export the CipherBird API. */
#if !defined(CIPHERBIRD_BUILD_SHARED) && !defined(CIPHERBIRD_STATIC)
#define CIPHERBIRD_BUILD_SHARED
#endif
#include "../cipherbird_c.h"
#include <cipherbird/types.hpp>
#include <sodium.h>

#include <array>
#include <cstdlib>
#include <cstring>
#include <iterator>
#include <memory>
#include <new>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <vector>

namespace cipherbird_bridge {

/** Copy bytes into a malloc'd CryptoBuffer. Data is never NULL, even for an
 *  empty result (one byte is allocated), so NULL always means an error; a
 *  failed allocation throws std::bad_alloc, which every C ABI function turns
 *  into an "out of memory" error instead of an empty success. */
CryptoBuffer to_cbuf(std::span<const uint8_t> bytes);

CryptoBuffer to_cbuf(const crypto::SecureBuffer& sb);

CryptoBuffer to_cbuf(const crypto::PublicBuffer& pb);

/** Builds a struct of C buffers from every source buffer, or none: when an
 *  allocation fails, the copies already made are wiped and freed before
 *  std::bad_alloc propagates, so no secret is left in a half-built result. */
template <class T, class... B>
T to_cbuf_all(const B&... bufs) {
    std::array<CryptoBuffer, sizeof...(B)> c{};
    std::size_t made = 0;
    try {
        ((c[made] = to_cbuf(bufs), ++made), ...);
    } catch (...) {
        for (std::size_t i = 0; i < made; ++i) cipherbird_buffer_free(&c[i]);
        throw;
    }
    return std::apply([](auto&... b) { return T{ b... }; }, c);
}

/** Heap-duplicate a C++ string as a C string (for struct fields such as
 *  CryptoEntropyInfo.path); throws std::bad_alloc on failure. */
char* dup_str(const std::string& s);

/** A malloc'd buffer of n bytes (one byte when n is 0, so data is never
 *  NULL) for output written in place; throws std::bad_alloc. */
CryptoBuffer alloc_buf(size_t n);

/** The status a C++ error message implies (status.cpp, docs/ABI_V4.md). */
CryptoStatus classify(std::string_view message) noexcept;

/** Records message as this thread's last error and returns status. */
CryptoStatus fail(CryptoStatus status, std::string_view message) noexcept;

/** Records message under the status classify() gives it. */
CryptoStatus fail_from(std::string_view message) noexcept;

/** Clears this thread's last error and returns CIPHERBIRD_OK. */
CryptoStatus succeed() noexcept;

/** A span over caller memory. A NULL pointer with a non-zero length throws
 *  std::invalid_argument, which the C ABI functions report as
 *  CIPHERBIRD_E_ARGUMENT instead of reading through the NULL pointer. */
std::span<const uint8_t> sp(const uint8_t* p, size_t n);

/** A SecureBuffer copy of caller memory, checked like sp(). */
crypto::SecureBuffer sbuf(const uint8_t* p, size_t n);

/** A PublicBuffer copy of caller memory, checked like sp(). */
crypto::PublicBuffer pbuf(const uint8_t* p, size_t n);

/** Stores a copy of bytes in *out and succeeds. */
CryptoStatus put(CryptoBuffer* out, std::span<const uint8_t> bytes);

/** Stores a copy of any contiguous byte container in *out and succeeds. */
template <class B>
CryptoStatus put(CryptoBuffer* out, const B& bytes) {
    return put(out, std::span<const uint8_t>(bytes.data(), bytes.size()));
}

/** The C form of a crypto::Result whose value is bytes: a copy in *out, or
 *  the error's status and message. */
template <class R>
CryptoStatus put_result(CryptoBuffer* out, const R& r) {
    if (r.is_err()) return fail_from(r.error().message);
    return put(out, r.value());
}

/** The status of a crypto::Result whose value is not returned. */
template <class R>
CryptoStatus status_of(const R& r) {
    if (r.is_err()) return fail_from(r.error().message);
    return succeed();
}

/** Fills a struct of C buffers from every source buffer and succeeds. */
template <class T, class... B>
CryptoStatus put_all(T* out, const B&... bufs) {
    *out = to_cbuf_all<T>(bufs...);
    return succeed();
}

/** The C form of a key-pair result. */
template <class R>
CryptoStatus put_keypair(CryptoKeyPair* out, const R& r) {
    if (r.is_err()) return fail_from(r.error().message);
    return put_all(out, r.value().public_key, r.value().secret_key);
}

/** The C form of an encapsulation result. */
template <class R>
CryptoStatus put_encaps(CryptoKemEncapsResult* out, const R& r) {
    if (r.is_err()) return fail_from(r.error().message);
    return put_all(out, r.value().ciphertext, r.value().shared_secret);
}

inline constexpr const char* kNotInProfile = "not available in this build profile";

/** A span over optional caller memory: NULL means empty, whatever the
 *  length; otherwise checked like sp(). */
std::span<const uint8_t> opt_sp(const uint8_t* p, size_t n);

/** Build a SecureBuffer from a borrowed CryptoBuffer, tolerating null data. */
crypto::SecureBuffer sb_from(const CryptoBuffer& cb);

}

using namespace cipherbird_bridge;

/* Validates an out-parameter and zeroes what it points to, so a failure
 * leaves it safe to free. A NULL out-parameter is an argument error. */
#define CL_OUT(o) \
    do { \
        if (!(o)) return fail(CIPHERBIRD_E_ARGUMENT, "invalid argument: " #o " is NULL"); \
        *(o) = {}; \
    } while (0)

/* The catch clause of every function-try-block: no exception crosses the C
 * boundary, and each becomes a status. */
#define CL_STATUS \
    catch (const std::bad_alloc&) { return fail(CIPHERBIRD_E_NOMEM, "out of memory"); } \
    catch (const std::invalid_argument& e) { return fail(CIPHERBIRD_E_ARGUMENT, e.what()); } \
    catch (const std::exception& e) { return fail(CIPHERBIRD_E_INTERNAL, e.what()); } \
    catch (...) { return fail(CIPHERBIRD_E_INTERNAL, "internal error"); }

#endif
