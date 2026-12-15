/**
 * blst called directly: BLS12-381 minimal-pubkey-size signatures (public
 * key in G1, signature in G2), the scheme and DST CipherBird uses.
 */
#include <blst/blst.h>
#include <cstring>

#include "suite.hpp"

namespace bench {

namespace {

constexpr char DST[] = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_";
constexpr std::size_t DST_LEN = sizeof DST - 1;

const uint8_t* dst() { return reinterpret_cast<const uint8_t*>(DST); }

void sign(const blst_scalar& sk, const std::vector<uint8_t>& msg, uint8_t out[96]) {
    blst_p2 h, sig;
    blst_hash_to_g2(&h, msg.data(), msg.size(), dst(), DST_LEN, nullptr, 0);
    blst_sign_pk_in_g1(&sig, &h, &sk);
    blst_p2_compress(out, &sig);
}

/** Decompresses and subgroup-checks both points, then verifies: the work a verifier does with received bytes. */
bool verify(const std::vector<uint8_t>& pk, const std::vector<uint8_t>& msg, const std::vector<uint8_t>& sig) {
    blst_p1_affine p;
    blst_p2_affine s;
    if (blst_p1_uncompress(&p, pk.data()) != BLST_SUCCESS || !blst_p1_affine_in_g1(&p)) return false;
    if (blst_p2_uncompress(&s, sig.data()) != BLST_SUCCESS || !blst_p2_affine_in_g2(&s)) return false;
    return blst_core_verify_pk_in_g1(&p, &s, true, msg.data(), msg.size(), dst(), DST_LEN, nullptr, 0) == BLST_SUCCESS;
}

}

void add_blst(Cases& cases) {
    auto ikm = random_bytes(32), msg = random_bytes(64);
    blst_scalar sk;
    blst_keygen(&sk, ikm.data(), ikm.size(), nullptr, 0);
    blst_p1 pk_point;
    blst_sk_to_pk_in_g1(&pk_point, &sk);
    std::vector<uint8_t> pk(48), sig(96);
    blst_p1_compress(pk.data(), &pk_point);
    sign(sk, msg, sig.data());
    require(verify(pk, msg, sig), "blst bls12-381 verifies");
    msg[0] ^= 1;
    require(!verify(pk, msg, sig), "blst bls12-381 rejects a changed message");
    msg[0] ^= 1;
    cases.push_back({"blst", BENCH_BLST_VERSION, "bls12381-sign", 64, "scalar parsed once",
                     loop([sk, msg, out = std::vector<uint8_t>(96)]() mutable {
                         sign(sk, msg, out.data());
                         consume(out.data());
                     })});
    cases.push_back({"blst", BENCH_BLST_VERSION, "bls12381-verify", 64, "decompresses and subgroup-checks key and signature",
                     loop([pk, msg, sig] { bench_sink = static_cast<uint8_t>(bench_sink ^ verify(pk, msg, sig)); })});
}

}
