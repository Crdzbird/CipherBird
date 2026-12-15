/** EVP_PKEY helpers shared by the OpenSSL public-key files. */
#pragma once

#include <memory>
#include <openssl/crypto.h>
#include <openssl/evp.h>

#include "suite.hpp"

namespace bench {

using Pkey = std::shared_ptr<EVP_PKEY>;
using PkeyCtx = std::shared_ptr<EVP_PKEY_CTX>;

inline void add_openssl_case(Cases& cases, const char* op, std::size_t size, const char* notes, std::function<void(uint64_t)> body) {
    cases.push_back({"openssl", OpenSSL_version(OPENSSL_VERSION_STRING), op, size, notes, std::move(body)});
}

inline PkeyCtx ctx_for(const Pkey& key) { return {EVP_PKEY_CTX_new_from_pkey(nullptr, key.get(), nullptr), EVP_PKEY_CTX_free}; }

/** A key generator for the named algorithm, initialised once. */
inline PkeyCtx keygen_ctx(const char* name, const char* group) {
    PkeyCtx ctx(EVP_PKEY_CTX_new_from_name(nullptr, name, nullptr), EVP_PKEY_CTX_free);
    require(ctx && EVP_PKEY_keygen_init(ctx.get()) == 1, std::string("openssl keygen init ") + name);
    if (group) require(EVP_PKEY_CTX_set_group_name(ctx.get(), group) == 1, std::string("openssl group ") + group);
    return ctx;
}

/** Folds a fresh key's address into bench_sink so its generation is kept. */
inline void consume_key(const Pkey& key) {
    bench_sink = static_cast<uint8_t>(bench_sink ^ static_cast<uint8_t>(reinterpret_cast<uintptr_t>(key.get())));
}

inline Pkey generate(EVP_PKEY_CTX* ctx) {
    EVP_PKEY* key = nullptr;
    require(EVP_PKEY_generate(ctx, &key) == 1, "openssl keygen");
    return {key, EVP_PKEY_free};
}

}
