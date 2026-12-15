/** OpenSSL libcrypto called directly: X25519, secp256k1 signing, ML-KEM-768 and the X25519MLKEM768 hybrid. */
#include "openssl_pkey.hpp"

namespace bench {

namespace {

/** Encapsulates on a held context; returns the shared secret length. */
std::size_t encaps(EVP_PKEY_CTX* ctx, std::vector<uint8_t>& ct, std::vector<uint8_t>& ss) {
    std::size_t ct_len = ct.size(), ss_len = ss.size();
    require(EVP_PKEY_encapsulate(ctx, ct.data(), &ct_len, ss.data(), &ss_len) == 1, "openssl encapsulate");
    return ss_len;
}

void decaps(EVP_PKEY_CTX* ctx, const std::vector<uint8_t>& ct, std::vector<uint8_t>& ss) {
    std::size_t ss_len = ss.size();
    require(EVP_PKEY_decapsulate(ctx, ss.data(), &ss_len, ct.data(), ct.size()) == 1, "openssl decapsulate");
}

/** Contexts for one KEM key: an encapsulator and a decapsulator, each initialised once. */
struct Kem {
    PkeyCtx gen, enc, dec;
    std::vector<uint8_t> ct, ss;
};

Kem make_kem(const char* name) {
    Kem k{keygen_ctx(name, nullptr), nullptr, nullptr, {}, {}};
    Pkey key = generate(k.gen.get());
    k.enc = ctx_for(key);
    k.dec = ctx_for(key);
    std::size_t ct_len = 0, ss_len = 0;
    require(EVP_PKEY_encapsulate_init(k.enc.get(), nullptr) == 1 && EVP_PKEY_decapsulate_init(k.dec.get(), nullptr) == 1 &&
                EVP_PKEY_encapsulate(k.enc.get(), nullptr, &ct_len, nullptr, &ss_len) == 1,
            std::string("openssl kem setup ") + name);
    k.ct.resize(ct_len);
    k.ss.resize(ss_len);
    std::vector<uint8_t> back(ss_len);
    encaps(k.enc.get(), k.ct, k.ss);
    decaps(k.dec.get(), k.ct, back);
    require(back == k.ss, std::string("openssl kem sides agree ") + name);
    return k;
}

void add_kems(Cases& cases) {
    const char* note = "EVP_PKEY_encapsulate and _decapsulate on held contexts";
    Kem m = make_kem("ML-KEM-768");
    add_openssl_case(cases, "mlkem768-keygen", 0, note, loop([gen = m.gen] { consume_key(generate(gen.get())); }));
    add_openssl_case(cases, "mlkem768-encaps", 0, note, loop([m]() mutable { encaps(m.enc.get(), m.ct, m.ss); consume(m.ss.data()); }));
    add_openssl_case(cases, "mlkem768-decaps", 0, note, loop([m]() mutable { decaps(m.dec.get(), m.ct, m.ss); consume(m.ss.data()); }));
    Kem h = make_kem("X25519MLKEM768");
    add_openssl_case(cases, "hybrid-kem-x25519-mlkem768", 0,
                     "X25519MLKEM768, the TLS hybrid group: both secrets concatenated (64 bytes), no combiner KDF",
                     loop([h]() mutable {
                         encaps(h.enc.get(), h.ct, h.ss);
                         decaps(h.dec.get(), h.ct, h.ss);
                         consume(h.ss.data());
                     }));
}

void add_x25519(Cases& cases) {
    auto gen = keygen_ctx("X25519", nullptr);
    Pkey a = generate(gen.get()), b = generate(gen.get());
    PkeyCtx ab = ctx_for(a), ba = ctx_for(b);
    require(EVP_PKEY_derive_init(ab.get()) == 1 && EVP_PKEY_derive_set_peer(ab.get(), b.get()) == 1 &&
                EVP_PKEY_derive_init(ba.get()) == 1 && EVP_PKEY_derive_set_peer(ba.get(), a.get()) == 1,
            "openssl x25519 setup");
    auto derive = [](EVP_PKEY_CTX* ctx, uint8_t* out) {
        std::size_t len = 32;
        require(EVP_PKEY_derive(ctx, out, &len) == 1 && len == 32, "openssl x25519 derive");
    };
    std::vector<uint8_t> s1(32), s2(32);
    derive(ab.get(), s1.data());
    derive(ba.get(), s2.data());
    require(s1 == s2, "openssl x25519 sides agree");
    add_openssl_case(cases, "x25519", 0, "EVP_PKEY_derive with the peer key set once",
                     loop([ab, derive, out = s1]() mutable { derive(ab.get(), out.data()); consume(out.data()); }));
}

void add_secp256k1_sign(Cases& cases) {
    auto gen = keygen_ctx("EC", "secp256k1");
    PkeyCtx ctx = ctx_for(generate(gen.get()));
    auto digest = random_bytes(32);
    std::vector<uint8_t> sig(72);
    std::size_t len = sig.size();
    require(EVP_PKEY_sign_init(ctx.get()) == 1 && EVP_PKEY_sign(ctx.get(), sig.data(), &len, digest.data(), 32) == 1 &&
                EVP_PKEY_verify_init(ctx.get()) == 1 && EVP_PKEY_verify(ctx.get(), sig.data(), len, digest.data(), 32) == 1,
            "openssl secp256k1 verifies");
    add_openssl_case(cases, "secp256k1-sign", 32, "EVP_PKEY_sign over the digest, generic prime-curve code, random nonce, DER",
                     loop([ctx, digest, sig]() mutable {
                         std::size_t n = sig.size();
                         require(EVP_PKEY_sign_init(ctx.get()) == 1 && EVP_PKEY_sign(ctx.get(), sig.data(), &n, digest.data(), 32) == 1,
                                 "openssl secp256k1 sign");
                         consume(sig.data());
                     }));
}

}

void add_openssl_exchange(Cases& cases) {
    add_x25519(cases);
    add_secp256k1_sign(cases);
    add_kems(cases);
}

}
