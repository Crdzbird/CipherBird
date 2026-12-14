/*
 * Internal to the C ABI bridge (bridge/src): the helpers every translation
 * unit shares, and the exception-isolation fallbacks.
 *
 * Boundary contract: no C++ exception may cross the extern "C" boundary,
 * which is undefined behaviour in the host runtime (Dart, Go, Node, ...).
 * Every entry point that can allocate is a function-try-block whose catch
 * returns a safe failure value through the CL_FAIL_* macros below, and those
 * handlers only call dup_err_cstr() (malloc based, noexcept), so they cannot
 * throw. A NULL pointer with a non-zero length is reported as an argument
 * error, a failed allocation as "out of memory", and a successful buffer
 * result always has non-NULL data, so NULL data means an error.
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

/** Heap-duplicate a C++ string as a C string. */
char* dup_str(const std::string& s);

/** Heap-duplicate a C string literal; noexcept, so safe to call from catch. */
char* dup_err_cstr(const char* s) noexcept;

/** Make a success CryptoBufferResult. */
CryptoBufferResult ok_buf(const crypto::SecureBuffer& sb);

/** Make a success CryptoBufferResult from a public buffer. */
CryptoBufferResult ok_buf(const crypto::PublicBuffer& d);

/** A malloc'd output buffer of n bytes for a digest written in place. */
CryptoBufferResult digest_buf(size_t n);

/** Make an error CryptoBufferResult. */
CryptoBufferResult err_buf(const std::string& msg);

/** Make an error CryptoBufferResult from a literal; never throws, so the
 *  stubs that have no function-try-block may call it. */
CryptoBufferResult err_buf(const char* msg) noexcept;

/** Make a null CryptoBuffer. */
CryptoBuffer null_buf();

/** A span over caller memory. A NULL pointer with a non-zero length throws
 *  std::invalid_argument, which the C ABI functions report as an error
 *  instead of reading through the NULL pointer. */
std::span<const uint8_t> sp(const uint8_t* p, size_t n);

/** A SecureBuffer copy of caller memory, checked like sp(). */
crypto::SecureBuffer sbuf(const uint8_t* p, size_t n);

/** A PublicBuffer copy of caller memory, checked like sp(). */
crypto::PublicBuffer pbuf(const uint8_t* p, size_t n);

/** A success result holding a copy of any contiguous byte container. */
template <class B>
CryptoBufferResult ok_bytes(const B& bytes) {
    return { to_cbuf(std::span<const uint8_t>(bytes.data(), bytes.size())), nullptr };
}

/** The C form of a crypto::Result whose value is bytes: its error message,
 *  or a copy of the value. */
template <class R>
CryptoBufferResult buf_result(const R& r) {
    if (r.is_err()) return err_buf(r.error().message);
    return ok_bytes(r.value());
}

/** The C form of a crypto::Result whose value is not returned: ok, or the
 *  error's message. */
template <class R>
CryptoResult status_result(const R& r) {
    if (r.is_err()) return CryptoResult{ 0, dup_str(r.error().message) };
    return CryptoResult{ 1, nullptr };
}

/** Stores a copy of msg in *out_error when the caller passed an error slot. */
void set_error(char** out_error, const std::string& msg);

/** Clears the caller's error slot on success. */
inline void clear_error(char** out_error) noexcept {
    if (out_error) *out_error = nullptr;
}

/** The C form of a key-pair result: both keys, or two NULL buffers. */
template <class R>
CryptoKeyPair keypair_result(const R& r) {
    if (r.is_err()) return CryptoKeyPair{};
    return to_cbuf_all<CryptoKeyPair>(r.value().public_key, r.value().secret_key);
}

/** The C form of an encapsulation result, reporting a failure through
 *  out_error. */
template <class R>
CryptoKemEncapsResult encaps_result(const R& r, char** out_error) {
    if (r.is_err()) {
        set_error(out_error, r.error().message);
        return CryptoKemEncapsResult{};
    }
    clear_error(out_error);
    return to_cbuf_all<CryptoKemEncapsResult>(r.value().ciphertext, r.value().shared_secret);
}

inline constexpr const char* kNotInProfile = "not available in this build profile";

/** A span over optional caller memory: NULL means empty, whatever the
 *  length; otherwise checked like sp(). */
std::span<const uint8_t> opt_sp(const uint8_t* p, size_t n);

/** Build a SecureBuffer from a borrowed CryptoBuffer, tolerating null data. */
crypto::SecureBuffer sb_from(const CryptoBuffer& cb);

}

using namespace cipherbird_bridge;

/* Exception-isolation fallbacks, one per return type, used as the catch
 * clause of each function-try-block. */

#define CL_FAIL_BUFRES \
    catch (const std::bad_alloc&) { return CryptoBufferResult{ {nullptr, 0}, dup_err_cstr("out of memory") }; } \
    catch (const std::invalid_argument& e) { return CryptoBufferResult{ {nullptr, 0}, dup_err_cstr(e.what()) }; } \
    catch (...) { return CryptoBufferResult{ {nullptr, 0}, dup_err_cstr("internal error") }; }
#define CL_FAIL_BUF    catch (...) { return CryptoBuffer{nullptr, 0}; }
#define CL_FAIL_INT    catch (...) { return 0; }
#define CL_FAIL_PTR    catch (...) { return nullptr; }
#define CL_FAIL_VOID   catch (...) { return; }
#define CL_FAIL_KP     catch (...) { return CryptoKeyPair{}; }
#define CL_FAIL_BUNDLE \
    catch (const std::bad_alloc&) { if (out_error) *out_error = dup_err_cstr("out of memory"); return CryptoAsymBundle{}; } \
    catch (const std::invalid_argument& e) { if (out_error) *out_error = dup_err_cstr(e.what()); return CryptoAsymBundle{}; } \
    catch (...) { if (out_error) *out_error = dup_err_cstr("internal error"); return CryptoAsymBundle{}; }
#define CL_FAIL_BUNDLE_NOERR catch (...) { return CryptoAsymBundle{}; }
#define CL_FAIL_PKT \
    catch (const std::bad_alloc&) { if (out_error) *out_error = dup_err_cstr("out of memory"); return CryptoPacket{}; } \
    catch (const std::invalid_argument& e) { if (out_error) *out_error = dup_err_cstr(e.what()); return CryptoPacket{}; } \
    catch (...) { if (out_error) *out_error = dup_err_cstr("internal error"); return CryptoPacket{}; }
#define CL_FAIL_HANDLE \
    catch (const std::bad_alloc&) { if (out_error) *out_error = dup_err_cstr("out of memory"); return nullptr; } \
    catch (const std::invalid_argument& e) { if (out_error) *out_error = dup_err_cstr(e.what()); return nullptr; } \
    catch (...) { if (out_error) *out_error = dup_err_cstr("internal error"); return nullptr; }
#define CL_FAIL_DERIVED catch (...) { return CryptoDerivedKeys{}; }
#define CL_FAIL_KEM \
    catch (const std::bad_alloc&) { if (out_error) *out_error = dup_err_cstr("out of memory"); return CryptoKemEncapsResult{ {nullptr,0}, {nullptr,0} }; } \
    catch (const std::invalid_argument& e) { if (out_error) *out_error = dup_err_cstr(e.what()); return CryptoKemEncapsResult{ {nullptr,0}, {nullptr,0} }; } \
    catch (...) { if (out_error) *out_error = dup_err_cstr("internal error"); return CryptoKemEncapsResult{ {nullptr,0}, {nullptr,0} }; }
#define CL_FAIL_INFO   catch (...) { return CryptoEntropyInfo{nullptr, 0, 0, 0.0}; }
#define CL_FAIL_RESULT \
    catch (const std::bad_alloc&) { return CryptoResult{0, dup_err_cstr("out of memory")}; } \
    catch (const std::invalid_argument& e) { return CryptoResult{0, dup_err_cstr(e.what())}; } \
    catch (...) { return CryptoResult{0, dup_err_cstr("internal error")}; }
#define CL_FAIL_SIZE   catch (...) { return 0; }
#define CL_FAIL_PASETO catch (...) { if (out_len) *out_len = 0; return CIPHERBIRD_PASETO_ERR_INTERNAL; }

#endif
