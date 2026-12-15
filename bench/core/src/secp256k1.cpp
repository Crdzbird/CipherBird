/** bitcoin-core libsecp256k1 called directly. CipherBird's secp256k1 is this code. */
#include <memory>
#include <secp256k1.h>
#include <secp256k1_recovery.h>

#include "suite.hpp"

namespace bench {

namespace {

using Context = std::shared_ptr<secp256k1_context>;

/** A recoverable signature serialised as r || s || recovery id, the form CipherBird returns. */
void sign(const Context& ctx, const std::vector<uint8_t>& digest, const std::vector<uint8_t>& sk, uint8_t out[65]) {
    secp256k1_ecdsa_recoverable_signature sig;
    int recid = 0;
    require(secp256k1_ecdsa_sign_recoverable(ctx.get(), &sig, digest.data(), sk.data(), nullptr, nullptr) == 1,
            "libsecp256k1 sign");
    secp256k1_ecdsa_recoverable_signature_serialize_compact(ctx.get(), out, &recid, &sig);
    out[64] = static_cast<uint8_t>(recid);
}

}

void add_secp256k1(Cases& cases) {
    Context ctx(secp256k1_context_create(SECP256K1_CONTEXT_NONE), secp256k1_context_destroy);
    auto seed = random_bytes(32), digest = random_bytes(32);
    require(secp256k1_context_randomize(ctx.get(), seed.data()) == 1, "libsecp256k1 randomize");
    std::vector<uint8_t> sk;
    do sk = random_bytes(32);
    while (secp256k1_ec_seckey_verify(ctx.get(), sk.data()) != 1);
    secp256k1_pubkey pk;
    secp256k1_ecdsa_signature plain;
    uint8_t rs[65];
    sign(ctx, digest, sk, rs);
    require(secp256k1_ec_pubkey_create(ctx.get(), &pk, sk.data()) == 1 &&
                secp256k1_ecdsa_signature_parse_compact(ctx.get(), &plain, rs) == 1 &&
                secp256k1_ecdsa_verify(ctx.get(), &plain, digest.data(), &pk) == 1,
            "libsecp256k1 verifies");
    cases.push_back({"libsecp256k1", BENCH_SECP256K1_VERSION, "secp256k1-sign", 32,
                     "recoverable signature, RFC 6979 nonce, randomized context made once",
                     loop([ctx, digest, sk, out = std::vector<uint8_t>(65)]() mutable {
                         sign(ctx, digest, sk, out.data());
                         consume(out.data());
                     })});
}

}
