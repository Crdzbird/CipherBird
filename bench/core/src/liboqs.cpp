/** liboqs called directly: ML-KEM-768 and ML-DSA-65 with their objects made once. */
#include <memory>
#include <oqs/oqs.h>

#include "suite.hpp"

namespace bench {

namespace {

constexpr const char* NOTE = "aarch64 implementations of the Homebrew build; OQS object made once, caller-owned buffers";

void add(Cases& cases, const char* op, std::size_t size, std::function<void(uint64_t)> body) {
    cases.push_back({"liboqs", OQS_version(), op, size, NOTE, std::move(body)});
}

void add_kem(Cases& cases) {
    std::shared_ptr<OQS_KEM> kem(OQS_KEM_new(OQS_KEM_alg_ml_kem_768), OQS_KEM_free);
    require(kem != nullptr, "liboqs ML-KEM-768 is enabled");
    std::vector<uint8_t> pk(kem->length_public_key), sk(kem->length_secret_key), ct(kem->length_ciphertext);
    std::vector<uint8_t> s1(kem->length_shared_secret), s2(kem->length_shared_secret);
    require(OQS_KEM_keypair(kem.get(), pk.data(), sk.data()) == OQS_SUCCESS &&
                OQS_KEM_encaps(kem.get(), ct.data(), s1.data(), pk.data()) == OQS_SUCCESS &&
                OQS_KEM_decaps(kem.get(), s2.data(), ct.data(), sk.data()) == OQS_SUCCESS && s1 == s2,
            "liboqs ml-kem-768 sides agree");
    add(cases, "mlkem768-keygen", 0, loop([kem, p = pk, s = sk]() mutable {
            require(OQS_KEM_keypair(kem.get(), p.data(), s.data()) == OQS_SUCCESS, "liboqs keypair");
            consume(p.data());
        }));
    add(cases, "mlkem768-encaps", 0, loop([kem, pk, c = ct, s = s1]() mutable {
            require(OQS_KEM_encaps(kem.get(), c.data(), s.data(), pk.data()) == OQS_SUCCESS, "liboqs encaps");
            consume(s.data());
        }));
    add(cases, "mlkem768-decaps", 0, loop([kem, ct, sk, s = s2]() mutable {
            require(OQS_KEM_decaps(kem.get(), s.data(), ct.data(), sk.data()) == OQS_SUCCESS, "liboqs decaps");
            consume(s.data());
        }));
}

void add_sig(Cases& cases) {
    std::shared_ptr<OQS_SIG> sig(OQS_SIG_new(OQS_SIG_alg_ml_dsa_65), OQS_SIG_free);
    require(sig != nullptr, "liboqs ML-DSA-65 is enabled");
    std::vector<uint8_t> pk(sig->length_public_key), sk(sig->length_secret_key), s(sig->length_signature);
    auto msg = random_bytes(64);
    std::size_t len = 0;
    require(OQS_SIG_keypair(sig.get(), pk.data(), sk.data()) == OQS_SUCCESS &&
                OQS_SIG_sign(sig.get(), s.data(), &len, msg.data(), msg.size(), sk.data()) == OQS_SUCCESS &&
                OQS_SIG_verify(sig.get(), msg.data(), msg.size(), s.data(), len, pk.data()) == OQS_SUCCESS,
            "liboqs ml-dsa-65 verifies");
    s.resize(len);
    add(cases, "mldsa65-keygen", 0, loop([sig, p = pk, k = sk]() mutable {
            require(OQS_SIG_keypair(sig.get(), p.data(), k.data()) == OQS_SUCCESS, "liboqs keypair");
            consume(p.data());
        }));
    add(cases, "mldsa65-sign", 64, loop([sig, msg, sk, out = s]() mutable {
            std::size_t n = 0;
            require(OQS_SIG_sign(sig.get(), out.data(), &n, msg.data(), msg.size(), sk.data()) == OQS_SUCCESS, "liboqs sign");
            consume(out.data());
        }));
    add(cases, "mldsa65-verify", 64, loop([sig, msg, s, pk] {
            bench_sink = static_cast<uint8_t>(
                bench_sink ^ OQS_SIG_verify(sig.get(), msg.data(), msg.size(), s.data(), s.size(), pk.data()));
        }));
}

}

void add_liboqs(Cases& cases) {
    add_kem(cases);
    add_sig(cases);
}

}
