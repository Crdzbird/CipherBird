/** libsodium called directly: Ed25519, X25519, ML-KEM-768, X-Wing and Argon2id. */
#include <cstring>
#include <sodium.h>

#include "suite.hpp"

namespace bench {

namespace {

constexpr const char* KEM_NOTE = "libsodium's own ML-KEM-768 (not liboqs)";

void add(Cases& cases, const char* op, std::size_t size, const char* notes, std::function<void(uint64_t)> body) {
    cases.push_back({"libsodium", sodium_version_string(), op, size, notes, std::move(body)});
}

void add_curve25519(Cases& cases) {
    auto msg = random_bytes(64);
    std::vector<uint8_t> pk(32), sk(64), sig(64);
    crypto_sign_keypair(pk.data(), sk.data());
    crypto_sign_detached(sig.data(), nullptr, msg.data(), msg.size(), sk.data());
    add(cases, "ed25519-keygen", 0, "", loop([p = std::vector<uint8_t>(32), s = std::vector<uint8_t>(64)]() mutable {
            crypto_sign_keypair(p.data(), s.data());
            consume(p.data());
        }));
    add(cases, "ed25519-sign", 64, "", loop([msg, sk, out = std::vector<uint8_t>(64)]() mutable {
            crypto_sign_detached(out.data(), nullptr, msg.data(), msg.size(), sk.data());
            consume(out.data());
        }));
    add(cases, "ed25519-verify", 64, "", loop([msg, sig, pk] {
            bench_sink = static_cast<uint8_t>(bench_sink ^ crypto_sign_verify_detached(sig.data(), msg.data(), msg.size(), pk.data()));
        }));
    auto a_sk = random_bytes(32);
    std::vector<uint8_t> b_pk(32);
    crypto_scalarmult_base(b_pk.data(), random_bytes(32).data());
    add(cases, "x25519", 0, "crypto_scalarmult", loop([a_sk, b_pk, out = std::vector<uint8_t>(32)]() mutable {
            require(crypto_scalarmult(out.data(), a_sk.data(), b_pk.data()) == 0, "libsodium x25519");
            consume(out.data());
        }));
}

void add_kems(Cases& cases) {
    std::vector<uint8_t> pk(crypto_kem_mlkem768_PUBLICKEYBYTES), sk(crypto_kem_mlkem768_SECRETKEYBYTES);
    std::vector<uint8_t> ct(crypto_kem_mlkem768_CIPHERTEXTBYTES), ss(32);
    crypto_kem_mlkem768_keypair(pk.data(), sk.data());
    require(crypto_kem_mlkem768_enc(ct.data(), ss.data(), pk.data()) == 0, "libsodium ml-kem-768 encaps");
    add(cases, "mlkem768-keygen", 0, KEM_NOTE, loop([p = pk, s = sk]() mutable {
            crypto_kem_mlkem768_keypair(p.data(), s.data());
            consume(p.data());
        }));
    add(cases, "mlkem768-encaps", 0, KEM_NOTE, loop([pk, c = ct, s = ss]() mutable {
            require(crypto_kem_mlkem768_enc(c.data(), s.data(), pk.data()) == 0, "libsodium ml-kem-768 encaps");
            consume(s.data());
        }));
    add(cases, "mlkem768-decaps", 0, KEM_NOTE, loop([ct, sk, s = ss]() mutable {
            require(crypto_kem_mlkem768_dec(s.data(), ct.data(), sk.data()) == 0, "libsodium ml-kem-768 decaps");
            consume(s.data());
        }));

    std::vector<uint8_t> xpk(crypto_kem_xwing_PUBLICKEYBYTES), xsk(crypto_kem_xwing_SECRETKEYBYTES);
    std::vector<uint8_t> xct(crypto_kem_xwing_CIPHERTEXTBYTES), s1(32), s2(32);
    crypto_kem_xwing_keypair(xpk.data(), xsk.data());
    require(crypto_kem_xwing_enc(xct.data(), s1.data(), xpk.data()) == 0 &&
                crypto_kem_xwing_dec(s2.data(), xct.data(), xsk.data()) == 0 && s1 == s2,
            "libsodium x-wing sides agree");
    add(cases, "hybrid-kem-x25519-mlkem768", 0, "X-Wing (X25519 and ML-KEM-768 joined by SHA3-256), the secret key is a seed",
        loop([xpk, xsk, c = xct, a = s1, b = s2]() mutable {
            require(crypto_kem_xwing_enc(c.data(), a.data(), xpk.data()) == 0 &&
                        crypto_kem_xwing_dec(b.data(), c.data(), xsk.data()) == 0, "libsodium x-wing");
            consume(b.data());
        }));
}

void add_argon2id(Cases& cases) {
    auto password = random_bytes(32), salt = random_bytes(16);
    add(cases, "argon2id", 32, "crypto_pwhash (p=1)", loop([password, salt, out = std::vector<uint8_t>(32)]() mutable {
            require(crypto_pwhash(out.data(), out.size(), reinterpret_cast<const char*>(password.data()), password.size(),
                                  salt.data(), 3, 65536ull * 1024, crypto_pwhash_ALG_ARGON2ID13) == 0, "libsodium argon2id");
            consume(out.data());
        }));
}

}

void add_libsodium_public_key(Cases& cases) {
    add_curve25519(cases);
    add_kems(cases);
    add_argon2id(cases);
}

}
