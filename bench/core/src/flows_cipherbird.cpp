/** CipherBird's C++ API as a Stack for the flow-* operations. */
#include <cipherbird/cipherbird.hpp>

#include "cipherbird_c.h"
#include "flows.hpp"

namespace bench {

namespace {

struct CipherBirdStack {
    decltype(crypto::asymmetric::Ed25519::generate_keypair()) ed = crypto::asymmetric::Ed25519::generate_keypair();
    crypto::pq::HybridKem::KeyPair kem = std::move(crypto::pq::HybridKem::generate_keypair().value());
    std::remove_cvref_t<decltype(crypto::ec::P256::generate_keypair().value())> p256 = std::move(crypto::ec::P256::generate_keypair().value());

    auto derive(View password, View salt) {
        return std::move(crypto::hash::Argon2id::derive_key({reinterpret_cast<const char*>(password.data()), password.size()}, salt, 32, 3, 65536ull * 1024).value());
    }
    auto seal(View key, View msg) { return std::move(crypto::symmetric::Aes256Gcm::encrypt(msg, key).value()); }
    auto open(View key, View ct) { return std::move(crypto::symmetric::Aes256Gcm::decrypt(ct, key).value()); }
    auto sha256(View msg) { return std::move(crypto::hash::Sha256::digest(msg).value()); }
    auto sign(View msg) { return std::move(crypto::asymmetric::Ed25519::sign(msg, ed.secret_key.span()).value()); }
    bool verify(View msg, View sig) { return crypto::asymmetric::Ed25519::verify(msg, sig, ed.public_key.span()); }
    auto encaps() {
        auto e = std::move(crypto::pq::HybridKem::encapsulate(kem.public_key.span()).value());
        return std::pair{std::move(e.ciphertext), std::move(e.shared_secret)};
    }
    auto decaps(View ct) { return std::move(crypto::pq::HybridKem::decapsulate(ct, kem.secret_key.span()).value()); }
    auto sign_p256(View msg) { return std::move(crypto::ec::P256::sign(p256.secret_key.span(), msg).value()); }
    bool verify_p256(View msg, View sig) { return crypto::ec::P256::verify(p256.public_key.span(), msg, sig); }
};

}

void add_cipherbird_flows(Cases& cases) {
    add_flows(cases, "cipherbird", CIPHERBIRD_VERSION_STRING, std::make_shared<CipherBirdStack>(),
              "C++ API; every result is a fresh buffer");
}

}
