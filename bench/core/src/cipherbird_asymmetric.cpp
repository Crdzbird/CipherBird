/** CipherBird's C++ API: signatures, key agreement and post-quantum KEMs. */
#include <algorithm>
#include <cipherbird/cipherbird.hpp>

#include "cipherbird_c.h"
#include "suite.hpp"

namespace bench {

namespace {

using crypto::asymmetric::Ed25519;
using crypto::asymmetric::X25519;
using crypto::bls::Bls12381;
using crypto::ec::P256;
using crypto::ec::Secp256k1;
using crypto::pq::HybridKem;
using crypto::pq::MlDsa;
using crypto::pq::MlKem;

constexpr const char* OQS_NOTE = "liboqs; builds an OQS object and blocks signals around every call";

std::vector<uint8_t> bytes(std::span<const uint8_t> s) { return {s.begin(), s.end()}; }

void add(Cases& cases, const char* op, std::size_t size, const char* notes, std::function<void(uint64_t)> body) {
    cases.push_back({"cipherbird", CIPHERBIRD_VERSION_STRING, op, size, notes, std::move(body)});
}

void add_classical(Cases& cases) {
    auto msg = random_bytes(64);
    auto ed = Ed25519::generate_keypair();
    auto ed_sk = bytes(ed.secret_key.span()), ed_pk = bytes(ed.public_key.span());
    auto ed_sig = Ed25519::sign(msg, ed_sk).value().release();
    require(Ed25519::verify(msg, ed_sig, ed_pk), "cipherbird ed25519 verifies");
    add(cases, "ed25519-keygen", 0, "libsodium", loop([] { consume(Ed25519::generate_keypair().public_key.data()); }));
    add(cases, "ed25519-sign", 64, "libsodium", loop([msg, ed_sk] { consume(Ed25519::sign(msg, ed_sk).value().data()); }));
    add(cases, "ed25519-verify", 64, "libsodium", loop([msg, ed_sig, ed_pk] {
            bench_sink = static_cast<uint8_t>(bench_sink ^ Ed25519::verify(msg, ed_sig, ed_pk));
        }));

    auto a = X25519::generate_keypair(), b = X25519::generate_keypair();
    auto a_sk = bytes(a.secret_key.span()), b_pk = bytes(b.public_key.span());
    auto ab = X25519::shared_secret(a_sk, b_pk);
    auto ba = X25519::shared_secret(b.secret_key.span(), a.public_key.span());
    require(std::equal(ab.value().span().begin(), ab.value().span().end(), ba.value().data()),
            "cipherbird x25519 sides agree");
    add(cases, "x25519", 0, "libsodium", loop([a_sk, b_pk] { consume(X25519::shared_secret(a_sk, b_pk).value().data()); }));

    auto p = std::move(P256::generate_keypair().value());
    auto p_sk = bytes(p.secret_key.span()), p_pk = bytes(p.public_key.span());
    auto p_sig = P256::sign(p_sk, msg).value().release();
    require(P256::verify(p_pk, msg, p_sig), "cipherbird p256 verifies");
    add(cases, "p256-sign", 64, "OpenSSL; imports the raw key into an EVP_PKEY per call, RFC 6979 nonce, DER to r||s",
        loop([p_sk, msg] { consume(P256::sign(p_sk, msg).value().data()); }));
    add(cases, "p256-verify", 64, "OpenSSL; imports the raw point and re-encodes r||s as DER per call",
        loop([p_pk, msg, p_sig] { bench_sink = static_cast<uint8_t>(bench_sink ^ P256::verify(p_pk, msg, p_sig)); }));

    auto k = Secp256k1::generate_keypair();
    auto k_sk = bytes(k.secret_key.span()), k_pk = bytes(k.public_key.span());
    auto digest = random_bytes(32);
    auto k_sig = Secp256k1::sign(digest, k_sk).value().release();
    require(Secp256k1::verify(digest, std::span(k_sig).first(64), k_pk), "cipherbird secp256k1 verifies");
    add(cases, "secp256k1-sign", 32, "libsecp256k1; recoverable signature, RFC 6979 nonce",
        loop([digest, k_sk] { consume(Secp256k1::sign(digest, k_sk).value().data()); }));
}

void add_post_quantum(Cases& cases) {
    auto kem = std::move(MlKem::generate_keypair().value());
    auto kem_pk = bytes(kem.public_key.span()), kem_sk = bytes(kem.secret_key.span());
    auto enc = std::move(MlKem::encapsulate(kem_pk).value());
    auto ct = bytes(enc.ciphertext.span());
    auto ss = std::move(MlKem::decapsulate(ct, kem_sk).value());
    require(std::equal(ss.span().begin(), ss.span().end(), enc.shared_secret.data()), "cipherbird ml-kem-768 sides agree");
    add(cases, "mlkem768-keygen", 0, OQS_NOTE, loop([] { consume(MlKem::generate_keypair().value().public_key.data()); }));
    add(cases, "mlkem768-encaps", 0, OQS_NOTE, loop([kem_pk] { consume(MlKem::encapsulate(kem_pk).value().ciphertext.data()); }));
    add(cases, "mlkem768-decaps", 0, OQS_NOTE, loop([ct, kem_sk] { consume(MlKem::decapsulate(ct, kem_sk).value().data()); }));

    auto msg = random_bytes(64);
    auto dsa = std::move(MlDsa::generate_keypair().value());
    auto dsa_pk = bytes(dsa.public_key.span()), dsa_sk = bytes(dsa.secret_key.span());
    auto sig = MlDsa::sign(msg, dsa_sk).value().release();
    require(MlDsa::verify(msg, sig, dsa_pk).is_ok(), "cipherbird ml-dsa-65 verifies");
    add(cases, "mldsa65-keygen", 0, OQS_NOTE, loop([] { consume(MlDsa::generate_keypair().value().public_key.data()); }));
    add(cases, "mldsa65-sign", 64, OQS_NOTE, loop([msg, dsa_sk] { consume(MlDsa::sign(msg, dsa_sk).value().data()); }));
    add(cases, "mldsa65-verify", 64, OQS_NOTE, loop([msg, sig, dsa_pk] {
            bench_sink = static_cast<uint8_t>(bench_sink ^ MlDsa::verify(msg, sig, dsa_pk).is_ok());
        }));

    auto hy = std::move(HybridKem::generate_keypair().value());
    auto hy_pk = bytes(hy.public_key.span()), hy_sk = bytes(hy.secret_key.span());
    auto hy_enc = std::move(HybridKem::encapsulate(hy_pk).value());
    auto hy_ss = std::move(HybridKem::decapsulate(hy_enc.ciphertext.span(), hy_sk).value());
    require(std::equal(hy_ss.span().begin(), hy_ss.span().end(), hy_enc.shared_secret.data()), "cipherbird hybrid kem sides agree");
    add(cases, "hybrid-kem-x25519-mlkem768", 0,
        "HybridKem: X25519 and liboqs ML-KEM-768 joined by HKDF-SHA256 (library-native combiner, not X-Wing)",
        loop([hy_pk, hy_sk] {
            auto e = std::move(HybridKem::encapsulate(hy_pk).value());
            consume(HybridKem::decapsulate(e.ciphertext.span(), hy_sk).value().data());
        }));
}

void add_bls(Cases& cases) {
    auto msg = random_bytes(64);
    auto kp = std::move(Bls12381::generate_keypair().value());
    auto sk = bytes(kp.secret_key.span()), pk = bytes(kp.public_key.span());
    auto sig = Bls12381::sign(msg, sk).value().release();
    require(Bls12381::verify(msg, sig, pk).is_ok(), "cipherbird bls12-381 verifies");
    add(cases, "bls12381-sign", 64, "blst; parses and checks the scalar per call",
        loop([msg, sk] { consume(Bls12381::sign(msg, sk).value().data()); }));
    add(cases, "bls12381-verify", 64, "blst; decompresses and subgroup-checks key and signature per call",
        loop([msg, sig, pk] { bench_sink = static_cast<uint8_t>(bench_sink ^ Bls12381::verify(msg, sig, pk).is_ok()); }));
}

}

void add_cipherbird_asymmetric(Cases& cases) {
    add_classical(cases);
    add_post_quantum(cases);
    add_bls(cases);
}

}
