/** OpenSSL libcrypto called directly: signatures, X25519 and the KEMs through EVP_PKEY. */
#include "openssl_pkey.hpp"

namespace bench {

namespace {

using MdCtx = std::shared_ptr<EVP_MD_CTX>;

/** EVP_DigestSign on a reset context; md is nullptr for Ed25519 and ML-DSA. */
std::size_t sign(EVP_MD_CTX* ctx, const char* md, EVP_PKEY* key, const std::vector<uint8_t>& msg, uint8_t* sig, std::size_t cap) {
    std::size_t len = cap;
    require(EVP_MD_CTX_reset(ctx) == 1 && EVP_DigestSignInit_ex(ctx, nullptr, md, nullptr, nullptr, key, nullptr) == 1 &&
                EVP_DigestSign(ctx, sig, &len, msg.data(), msg.size()) == 1, "openssl sign");
    return len;
}

bool verify(EVP_MD_CTX* ctx, const char* md, EVP_PKEY* key, const std::vector<uint8_t>& msg, const std::vector<uint8_t>& sig) {
    return EVP_MD_CTX_reset(ctx) == 1 && EVP_DigestVerifyInit_ex(ctx, nullptr, md, nullptr, nullptr, key, nullptr) == 1 &&
           EVP_DigestVerify(ctx, sig.data(), sig.size(), msg.data(), msg.size()) == 1;
}

/** Sign and verify rows, and a keygen row when the operation list has one. */
void add_signature(Cases& cases, const std::string& prefix, bool with_keygen, const char* name, const char* group,
                   const char* md, std::size_t cap, const char* notes) {
    auto gen = keygen_ctx(name, group);
    Pkey key = generate(gen.get());
    MdCtx ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    auto msg = random_bytes(64);
    std::vector<uint8_t> sig(cap);
    sig.resize(sign(ctx.get(), md, key.get(), msg, sig.data(), cap));
    require(verify(ctx.get(), md, key.get(), msg, sig), "openssl " + prefix + " verifies");
    if (with_keygen)
        add_openssl_case(cases, (prefix + "-keygen").c_str(), 0, notes, loop([gen] { consume_key(generate(gen.get())); }));
    add_openssl_case(cases, (prefix + "-sign").c_str(), 64, notes, loop([=, out = std::vector<uint8_t>(cap)]() mutable {
            sign(ctx.get(), md, key.get(), msg, out.data(), cap);
            consume(out.data());
        }));
    add_openssl_case(cases, (prefix + "-verify").c_str(), 64, notes,
        loop([=] { bench_sink = static_cast<uint8_t>(bench_sink ^ verify(ctx.get(), md, key.get(), msg, sig)); }));
}

}

void add_openssl_public_key(Cases& cases) {
    add_signature(cases, "ed25519", true, "ED25519", nullptr, nullptr, 64, "EVP_DigestSign with a held EVP_PKEY");
    add_signature(cases, "p256", false, "EC", "P-256", "SHA256", 72,
                  "EVP_DigestSign with a held EVP_PKEY, OpenSSL's default random nonce, DER signature");
    add_signature(cases, "mldsa65", true, "ML-DSA-65", nullptr, nullptr, 3309, "EVP_DigestSign with a held EVP_PKEY");
    add_openssl_exchange(cases);
}

}
