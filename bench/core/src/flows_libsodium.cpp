/** libsodium as a Stack for the flow-* operations. It has no P-256. */
#include <sodium.h>

#include "flows.hpp"

namespace bench {

namespace {

using Bytes = std::vector<uint8_t>;

constexpr std::size_t NONCE = crypto_aead_aes256gcm_NPUBBYTES, TAG = crypto_aead_aes256gcm_ABYTES;

struct SodiumStack {
    Bytes ed_pk = Bytes(crypto_sign_PUBLICKEYBYTES), ed_sk = Bytes(crypto_sign_SECRETKEYBYTES);
    Bytes kem_pk = Bytes(crypto_kem_xwing_PUBLICKEYBYTES), kem_sk = Bytes(crypto_kem_xwing_SECRETKEYBYTES);

    SodiumStack() {
        crypto_sign_keypair(ed_pk.data(), ed_sk.data());
        crypto_kem_xwing_keypair(kem_pk.data(), kem_sk.data());
    }

    Bytes derive(View password, View salt) {
        Bytes out(32);
        require(crypto_pwhash(out.data(), 32, reinterpret_cast<const char*>(password.data()), password.size(), salt.data(), 3,
                              65536ull * 1024, crypto_pwhash_ALG_ARGON2ID13) == 0, "libsodium flow argon2id");
        return out;
    }
    Bytes seal(View key, View msg) {
        Bytes out(NONCE + msg.size() + TAG);
        randombytes_buf(out.data(), NONCE);
        crypto_aead_aes256gcm_encrypt(out.data() + NONCE, nullptr, msg.data(), msg.size(), nullptr, 0, nullptr, out.data(), key.data());
        return out;
    }
    Bytes open(View key, View ct) {
        Bytes out(ct.size() - NONCE - TAG);
        require(crypto_aead_aes256gcm_decrypt(out.data(), nullptr, nullptr, ct.data() + NONCE, ct.size() - NONCE, nullptr, 0,
                                              ct.data(), key.data()) == 0, "libsodium flow open");
        return out;
    }
    Bytes sha256(View msg) {
        Bytes out(32);
        crypto_hash_sha256(out.data(), msg.data(), msg.size());
        return out;
    }
    Bytes sign(View msg) {
        Bytes out(64);
        crypto_sign_detached(out.data(), nullptr, msg.data(), msg.size(), ed_sk.data());
        return out;
    }
    bool verify(View msg, View sig) {
        return crypto_sign_verify_detached(sig.data(), msg.data(), msg.size(), ed_pk.data()) == 0;
    }
    std::pair<Bytes, Bytes> encaps() {
        Bytes ct(crypto_kem_xwing_CIPHERTEXTBYTES), ss(32);
        require(crypto_kem_xwing_enc(ct.data(), ss.data(), kem_pk.data()) == 0, "libsodium flow encaps");
        return {std::move(ct), std::move(ss)};
    }
    Bytes decaps(View ct) {
        Bytes ss(32);
        require(crypto_kem_xwing_dec(ss.data(), ct.data(), kem_sk.data()) == 0, "libsodium flow decaps");
        return ss;
    }
    Bytes sign_p256(View) { return {}; }
    bool verify_p256(View, View) { return false; }
};

}

void add_libsodium_flows(Cases& cases) {
    if (crypto_aead_aes256gcm_is_available() == 0) return;
    add_flows(cases, "libsodium", sodium_version_string(), std::make_shared<SodiumStack>(), "the hybrid KEM is X-Wing");
}

}
