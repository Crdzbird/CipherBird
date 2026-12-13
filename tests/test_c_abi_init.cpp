#include "test_framework.hpp"
#include "../bridge/cipherbird_c.h"
#include <stdexcept>
#include <string>
#include <vector>
using namespace test;

extern void (*cipherbird_testing_init_override)(void);

TEST("c-abi/init/success-returns-zero") {
    CHECK(cipherbird_init() == 0);
    CHECK(cipherbird_init() == 0);
}

TEST("c-abi/init/failure-returns-nonzero") {
    cipherbird_testing_init_override = [] { throw std::runtime_error("forced sodium_init failure"); };
    int rc = cipherbird_init();
    cipherbird_testing_init_override = nullptr;
    CHECK(rc != 0);
    CHECK(rc == -1);
    CHECK(cipherbird_init() == 0);
}

// A share record claiming a length near 2^32 must be refused by the parser;
// on a 32-bit size_t the old offset addition wrapped past the check.
#if defined(CIPHERBIRD_HAS_NATIVE_COMBINERS) && defined(CIPHERBIRD_HAS_MEDIA_ENTROPY)
TEST("c-abi/threshold/share-length-near-u32-max-rejected") {
    REQUIRE(cipherbird_init() == 0);
    const uint8_t pt[] = { 1, 2, 3 };
    CryptoBuffer shares{ nullptr, 0 };
    auto env = cipherbird_suite_seal_threshold(pt, sizeof pt, 3, 2, nullptr, 0, &shares);
    REQUIRE(env.error == nullptr);
    REQUIRE(shares.data != nullptr && shares.len > 5);
    std::vector<uint8_t> forged(shares.data, shares.data + shares.len);
    forged[1] = 0xff; forged[2] = 0xff; forged[3] = 0xff; forged[4] = 0xff;
    auto r = cipherbird_suite_open_threshold(env.buf.data, env.buf.len, forged.data(), forged.size(), nullptr, 0);
    CHECK(r.error != nullptr);
    if (r.error) cipherbird_str_free(r.error);
    cipherbird_buffer_free(&r.buf);
    cipherbird_buffer_free(&env.buf);
    cipherbird_buffer_free(&shares);
}

#endif

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
TEST("c-abi/keyring/hardware-slot-functions") {
    REQUIRE(cipherbird_init() == 0);
    auto kr = cipherbird_keyring_create();
    REQUIRE(kr != nullptr);
    const uint8_t id[] = { 'k', '1' };
    auto factor = cipherbird_keyring_add_hardware_slot(kr, id, sizeof id);
    REQUIRE(factor.error == nullptr);
    CHECK(factor.buf.len == 32);
    CHECK(cipherbird_keyring_slot_type(kr, 0) == 2);
    CHECK(cipherbird_keyring_slot_type(kr, 1) == -1);
    const uint8_t blob[] = { 9, 9, 9, 9 };
    CHECK(cipherbird_keyring_set_hardware_blob(kr, 0, blob, sizeof blob) == 1);
    CHECK(cipherbird_keyring_set_hardware_blob(kr, 1, blob, sizeof blob) == 0);
    CryptoBuffer out_id{ nullptr, 0 }, out_blob{ nullptr, 0 };
    CHECK(cipherbird_keyring_hardware_slot(kr, 0, &out_id, &out_blob) == 1);
    CHECK(out_id.len == 2 && out_blob.len == 4);
    auto ser = cipherbird_keyring_serialise(kr);
    REQUIRE(ser.error == nullptr);
    char* err = nullptr;
    auto loaded = cipherbird_keyring_deserialise(ser.buf.data, ser.buf.len, &err);
    REQUIRE(loaded != nullptr);
    auto master = cipherbird_keyring_unlock_with_hardware(loaded, 0, factor.buf.data, factor.buf.len);
    CHECK(master.error == nullptr && master.buf.len == 32);
    auto bad = cipherbird_keyring_unlock_with_hardware(loaded, 0, blob, sizeof blob);
    CHECK(bad.error != nullptr);
    if (bad.error) cipherbird_str_free(bad.error);
    cipherbird_buffer_free(&bad.buf);
    cipherbird_buffer_free(&master.buf);
    cipherbird_buffer_free(&ser.buf);
    cipherbird_buffer_free(&out_id);
    cipherbird_buffer_free(&out_blob);
    cipherbird_buffer_free(&factor.buf);
    cipherbird_keyring_free(loaded);
    cipherbird_keyring_free(kr);
}

#endif


#if defined(CIPHERBIRD_HAS_SODIUM_CRYPTO) && defined(CIPHERBIRD_HAS_PQ) && defined(CIPHERBIRD_HAS_OPENSSL)
namespace {
CryptoKeyPair& bob_identity() { static CryptoKeyPair kp = cipherbird_hybrid_sig_keygen(); return kp; }
const uint8_t* bob_id_public() { return bob_identity().public_key.data; }
size_t bob_id_public_len() { return bob_identity().public_key.len; }
const uint8_t* bob_id_secret() { return bob_identity().secret_key.data; }
size_t bob_id_secret_len() { return bob_identity().secret_key.len; }
}
#endif

namespace {
std::vector<uint8_t> take(CryptoBuffer b) {
    std::vector<uint8_t> v(b.data, b.data + b.len);
    cipherbird_buffer_free(&b);
    return v;
}
std::vector<uint8_t> take_ok(CryptoBufferResult r) {
    if (r.error) {
        std::string e = r.error;
        cipherbird_str_free(r.error);
        throw std::runtime_error("C ABI error: " + e);
    }
    return take(r.buf);
}
std::vector<uint8_t> txt(const char* s) { std::string t(s); return { t.begin(), t.end() }; }
}

#if defined(CIPHERBIRD_HAS_SODIUM_CRYPTO) && defined(CIPHERBIRD_HAS_PQ) && defined(CIPHERBIRD_HAS_OPENSSL)
TEST("c-abi/v2/xwing-suite2-session2-round-trips") {
    auto bob = cipherbird_xwing_keygen();
    REQUIRE(bob.public_key.len == 1216 && bob.secret_key.len == 32);
    char* err = nullptr;
    auto enc = cipherbird_xwing_encapsulate(bob.public_key.data, bob.public_key.len, &err);
    REQUIRE(err == nullptr && enc.ciphertext.len == 1120);
    auto ss = take_ok(cipherbird_xwing_decapsulate(enc.ciphertext.data, enc.ciphertext.len, bob.secret_key.data, bob.secret_key.len));
    CHECK(ss == take(enc.shared_secret));
    cipherbird_buffer_free(&enc.ciphertext);

    auto alice = cipherbird_hybrid_sig_keygen();
    auto pt = txt("wire 100 EUR");
    auto aad = txt("ctx");
    auto env = take_ok(cipherbird_suite2_seal(pt.data(), pt.size(), bob.public_key.data, bob.public_key.len,
        alice.secret_key.data, alice.secret_key.len, aad.data(), aad.size(), CIPHERBIRD_SUITE2_XWING_SIG));
    CHECK(cipherbird_suite2_suite_of(env.data(), env.size()) == CIPHERBIRD_SUITE2_XWING_SIG);
    auto opened = take_ok(cipherbird_suite2_open(env.data(), env.size(), bob.secret_key.data, bob.secret_key.len,
        bob.public_key.data, bob.public_key.len, alice.public_key.data, alice.public_key.len, aad.data(), aad.size()));
    CHECK(opened == pt);
    auto wrong = cipherbird_suite2_open(env.data(), env.size(), bob.secret_key.data, bob.secret_key.len,
        bob.public_key.data, bob.public_key.len, alice.public_key.data, alice.public_key.len, nullptr, 0);
    CHECK(wrong.error != nullptr); cipherbird_str_free(wrong.error);

    auto prekey = cipherbird_session2_generate_prekey(alice.secret_key.data, alice.secret_key.len);
    REQUIRE(prekey.public_key.len > 1216 && prekey.secret_key.len == 32);
    auto kem_pub = take_ok(cipherbird_session2_verify_prekey(prekey.public_key.data, prekey.public_key.len,
        alice.public_key.data, alice.public_key.len));
    CHECK(kem_pub.size() == 1216);
    auto initiator = cipherbird_session2_initiate(prekey.public_key.data, prekey.public_key.len,
        alice.public_key.data, alice.public_key.len, bob_id_public(), bob_id_public_len(), bob_id_secret(), bob_id_secret_len(), &err);
    REQUIRE(initiator != nullptr && err == nullptr);
    auto hs = take_ok(cipherbird_session2_handshake(initiator));
    auto claimed = take_ok(cipherbird_session2_claimed_initiator(hs.data(), hs.size()));
    CHECK(claimed == std::vector<uint8_t>(bob_id_public(), bob_id_public() + bob_id_public_len()));
    auto responder = cipherbird_session2_accept(hs.data(), hs.size(), prekey.public_key.data, prekey.public_key.len,
        prekey.secret_key.data, prekey.secret_key.len, alice.public_key.data, alice.public_key.len,
        alice.secret_key.data, alice.secret_key.len, claimed.data(), claimed.size(), &err);
    REQUIRE(responder != nullptr && err == nullptr);
    auto m = take_ok(cipherbird_session2_encrypt(initiator, pt.data(), pt.size(), nullptr, 0));
    CHECK(take_ok(cipherbird_session2_decrypt(responder, m.data(), m.size(), nullptr, 0)) == pt);
    auto reply = take_ok(cipherbird_session2_encrypt(responder, aad.data(), aad.size(), nullptr, 0));
    CHECK(take_ok(cipherbird_session2_decrypt(initiator, reply.data(), reply.size(), nullptr, 0)) == aad);
    auto stranger = cipherbird_session2_accept(hs.data(), hs.size(), prekey.public_key.data, prekey.public_key.len,
        prekey.secret_key.data, prekey.secret_key.len, alice.public_key.data, alice.public_key.len,
        alice.secret_key.data, alice.secret_key.len, alice.public_key.data, alice.public_key.len, &err);
    CHECK(stranger == nullptr && err != nullptr); cipherbird_str_free(err);
    cipherbird_session2_free(initiator); cipherbird_session2_free(responder);
    cipherbird_keypair_free(&bob); cipherbird_keypair_free(&alice); cipherbird_keypair_free(&prekey);
    CHECK(cipherbird_hpke_kem_available(0x647A) == 1);
    auto hk = cipherbird_hpke_keygen_kem(0x0041);
    REQUIRE(hk.public_key.len == 1184 && hk.secret_key.len == 64);
    CryptoBuffer henc{nullptr, 0};
    auto s_ctx = cipherbird_hpke_setup_s_kem(0x0041, 0, 1, 0, hk.public_key.data, hk.public_key.len,
        nullptr, 0, nullptr, 0, nullptr, 0, nullptr, 0, &henc, &err);
    REQUIRE(s_ctx != nullptr && err == nullptr && henc.len == 1088);
    auto r_ctx = cipherbird_hpke_setup_r_kem(0x0041, 0, 1, 0, henc.data, henc.len, hk.secret_key.data, hk.secret_key.len,
        nullptr, 0, nullptr, 0, nullptr, 0, nullptr, 0, &err);
    REQUIRE(r_ctx != nullptr && err == nullptr);
    auto hct = take_ok(cipherbird_hpke_seal(s_ctx, nullptr, 0, pt.data(), pt.size()));
    CHECK(take_ok(cipherbird_hpke_open(r_ctx, nullptr, 0, hct.data(), hct.size())) == pt);
    cipherbird_hpke_context_free(s_ctx); cipherbird_hpke_context_free(r_ctx);
    cipherbird_buffer_free(&henc); cipherbird_keypair_free(&hk);
}
#endif

#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
TEST("c-abi/fips/init-digest-gcm-envelope") {
    CHECK(cipherbird_fips_available() == 1);
    auto r = cipherbird_fips_init(nullptr, nullptr);
    REQUIRE(r.ok == 1);
    auto st = cipherbird_fips_status();
    CHECK(st.loaded == 1 && st.self_tests_passed == 1 && st.approved_mode == 1);
    std::string pname(st.provider_name ? st.provider_name : "");
    CHECK(pname.find("fips") != std::string::npos || pname.find("FIPS") != std::string::npos);
    CHECK(std::string(st.provider_version ? st.provider_version : "") == "3.1.2");
    cipherbird_fips_status_free(&st);
    auto abc = txt("abc");
    auto d = take_ok(cipherbird_fips_digest(0, abc.data(), abc.size()));
    CHECK(d.size() == 32 && d[0] == 0xba && d[31] == 0xad);
    auto key = take_ok(cipherbird_fips_random(32));
    auto wire = take_ok(cipherbird_fips_aes_gcm_encrypt(key.data(), key.size(), abc.data(), abc.size(), nullptr, 0));
    CHECK(take_ok(cipherbird_fips_aes_gcm_decrypt(key.data(), key.size(), wire.data(), wire.size(), nullptr, 0)) == abc);
    char* err = nullptr;
    auto env = cipherbird_fips_envelope_create(&err);
    REQUIRE(env != nullptr);
    auto pass = txt("correct horse battery staple");
    auto a = cipherbird_fips_envelope_add_passphrase_slot(env, pass.data(), pass.size(), 1000);
    REQUIRE(a.ok == 1);
    auto blob = take_ok(cipherbird_fips_envelope_serialise(env));
    cipherbird_fips_envelope_free(env);
    auto env2 = cipherbird_fips_envelope_deserialise(blob.data(), blob.size(), &err);
    REQUIRE(env2 != nullptr);
    CHECK(cipherbird_fips_envelope_slot_count(env2) == 1);
    auto master = take_ok(cipherbird_fips_envelope_unlock_with_passphrase(env2, pass.data(), pass.size()));
    CHECK(master.size() == 32);
    cipherbird_fips_envelope_free(env2);
    auto kp = cipherbird_fips_p256_keygen();
    REQUIRE(kp.public_key.len == 65);
    CryptoBuffer enc{nullptr, 0};
    auto ct = take_ok(cipherbird_fips_hpke_p256_seal(kp.public_key.data, kp.public_key.len, nullptr, 0, nullptr, 0, abc.data(), abc.size(), &enc));
    CHECK(take_ok(cipherbird_fips_hpke_p256_open(enc.data, enc.len, kp.secret_key.data, kp.secret_key.len,
        kp.public_key.data, kp.public_key.len, nullptr, 0, nullptr, 0, ct.data(), ct.size())) == abc);
    cipherbird_buffer_free(&enc); cipherbird_keypair_free(&kp);
    CHECK(cipherbird_xwing_keygen().public_key.len == 0);
}
#else
TEST("c-abi/fips/unavailable-outside-the-fips-profile") {
    CHECK(cipherbird_fips_available() == 0);
    auto r = cipherbird_fips_digest(0, nullptr, 0);
    CHECK(r.error != nullptr); cipherbird_str_free(r.error);
    auto st = cipherbird_fips_status();
    CHECK(st.loaded == 0); cipherbird_fips_status_free(&st);
}
#endif

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
TEST("c-abi/vault/create-rejects-short-master-key") {
    REQUIRE(cipherbird_init() == 0);
    std::vector<uint8_t> key(32, 0x42);
    CHECK(cipherbird_vault_create(nullptr, 32, 0) == nullptr);
    CHECK(cipherbird_vault_create(key.data(), 0, 0) == nullptr);
    CHECK(cipherbird_vault_create(key.data(), 5, 0) == nullptr);
    CHECK(cipherbird_vault_create(key.data(), 31, 0) == nullptr);
    auto v = cipherbird_vault_create(key.data(), 32, 0);
    CHECK(v != nullptr);
    if (v) cipherbird_vault_free(v);
    key.resize(64, 0x24);
    auto w = cipherbird_vault_create(key.data(), key.size(), 0);
    CHECK(w != nullptr);
    if (w) cipherbird_vault_free(w);
}
#endif

/// A NULL pointer with a non-zero length is an argument error, not a read
/// through NULL.
TEST("c-abi/contract/null-pointer-with-length-is-an-error") {
    REQUIRE(cipherbird_init() == 0);
    const uint8_t same[5] = { 1, 2, 3, 4, 5 };
    CHECK(cipherbird_secure_equal(nullptr, 5, same, sizeof same) == 0);
    CHECK(cipherbird_secure_equal(same, sizeof same, same, sizeof same) == 1);
#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
    auto r = cipherbird_sha256(nullptr, 5);
    REQUIRE(r.error != nullptr);
    CHECK(std::string(r.error).find("invalid argument") != std::string::npos);
    CHECK(r.buf.data == nullptr && r.buf.len == 0);
    cipherbird_str_free(r.error);
    auto empty = cipherbird_sha256(nullptr, 0);
    CHECK(empty.error == nullptr);
    CHECK(empty.buf.len == 32);
    cipherbird_buffer_free(&empty.buf);
#endif
}

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
/// A successful empty result still carries a non-NULL buffer, so NULL data
/// always means an error.
TEST("c-abi/contract/empty-success-is-not-null") {
    REQUIRE(cipherbird_init() == 0);
    uint8_t key[32] = {};
    auto box = cipherbird_xchacha20_encrypt(nullptr, 0, key, sizeof key, nullptr, 0);
    REQUIRE(box.error == nullptr);
    auto pt = cipherbird_xchacha20_decrypt(box.buf.data, box.buf.len, key, sizeof key, nullptr, 0);
    REQUIRE(pt.error == nullptr);
    CHECK(pt.buf.data != nullptr);
    CHECK(pt.buf.len == 0);
    cipherbird_buffer_free(&pt.buf);
    cipherbird_buffer_free(&box.buf);
}

/// HMAC-DRBG and Fortuna are in every profile with libsodium, the bank
/// profile included.
TEST("c-abi/contract/drbg-and-fortuna-in-every-sodium-profile") {
    REQUIRE(cipherbird_init() == 0);
    uint8_t entropy[48] = {};
    char* err = nullptr;
    auto d = cipherbird_drbg_instantiate(entropy, sizeof entropy, nullptr, 0, nullptr, 0, &err);
    REQUIRE(d != nullptr);
    CHECK(err == nullptr);
    auto out = cipherbird_drbg_generate(d, 16, nullptr, 0);
    CHECK(out.error == nullptr && out.buf.len == 16);
    cipherbird_buffer_free(&out.buf);
    cipherbird_drbg_free(d);
    auto f = cipherbird_fortuna_new();
    REQUIRE(f != nullptr);
    cipherbird_fortuna_add_entropy(f, 0, nullptr, 7);
    cipherbird_fortuna_free(f);
}
#endif

#ifdef CIPHERBIRD_PROFILE_CORE
/// The core profile exports every function of the header; the ones it
/// compiles out fail with a clear message instead of a missing symbol.
TEST("c-abi/core/excluded-functions-fail-cleanly") {
    REQUIRE(cipherbird_init() == 0);
    const uint8_t payload[] = { 1, 2, 3 };
    auto r = cipherbird_stego_embed("in.ppm", payload, sizeof payload, "out.ppm");
    CHECK(r.ok == 0);
    REQUIRE(r.error != nullptr);
    CHECK(std::string(r.error) == "not available in the core profile");
    cipherbird_str_free(r.error);
    char* err = nullptr;
    CHECK(cipherbird_entropy_from_file("x.png", &err) == nullptr);
    REQUIRE(err != nullptr);
    cipherbird_str_free(err);
    auto h = cipherbird_entropy_assess_file_health("x.png", 0);
    REQUIRE(h.error != nullptr);
    cipherbird_str_free(h.error);
    CHECK(cipherbird_stego_capacity("x.png") == 0);
}
#endif

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
/// The no-Argon2 preset round-trips, unknown presets are refused, and a
/// passphrase slot refuses the no-Argon2 preset and unknown presets.
TEST("c-abi/vault/kdf-presets") {
    REQUIRE(cipherbird_init() == 0);
    uint8_t key[32];
    for (int i = 0; i < 32; ++i) key[i] = uint8_t(i * 7 + 1);
    const uint8_t msg[] = { 'h', 'i' };
    CryptoVaultHandle fast = cipherbird_vault_create(key, sizeof key, CIPHERBIRD_KDF_WITHOUT_ARGON2);
    CryptoVaultHandle slow = cipherbird_vault_create(key, sizeof key, CIPHERBIRD_KDF_INTERACTIVE);
    REQUIRE(fast != nullptr);
    REQUIRE(slow != nullptr);
    CHECK(cipherbird_vault_create(key, sizeof key, 3) == nullptr);
    CHECK(cipherbird_vault_create(key, sizeof key, -1) == nullptr);
    char* err = nullptr;
    CryptoPacket pkt = cipherbird_vault_seal(fast, msg, sizeof msg, "ctx", &err);
    REQUIRE(err == nullptr);
    auto opened = cipherbird_vault_open(fast, &pkt, "ctx");
    REQUIRE(opened.error == nullptr);
    CHECK(opened.buf.len == sizeof msg);
    cipherbird_buffer_free(&opened.buf);
    auto cross = cipherbird_vault_open(slow, &pkt, "ctx");
    CHECK(cross.error != nullptr);
    if (cross.error) cipherbird_str_free(cross.error);
    cipherbird_packet_free(&pkt);
    cipherbird_vault_free(fast);
    cipherbird_vault_free(slow);

    CryptoKeyringHandle kr = cipherbird_keyring_create();
    REQUIRE(kr != nullptr);
    CHECK(cipherbird_keyring_add_passphrase_slot(kr, "pw", CIPHERBIRD_KDF_WITHOUT_ARGON2) == 0);
    CHECK(cipherbird_keyring_add_passphrase_slot(kr, "pw", 7) == 0);
    CHECK(cipherbird_keyring_slot_count(kr) == 0);
    cipherbird_keyring_free(kr);
}
#endif

void run_tests_c_abi_init() {
#if defined(CIPHERBIRD_HAS_NATIVE_COMBINERS) && defined(CIPHERBIRD_HAS_MEDIA_ENTROPY)
    RUN("c-abi/threshold/share-length-near-u32-max-rejected");
#endif
#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
    RUN("c-abi/keyring/hardware-slot-functions");
    RUN("c-abi/vault/create-rejects-short-master-key");
#endif
    RUN("c-abi/init/success-returns-zero");
#ifdef CIPHERBIRD_PROFILE_CORE
    RUN("c-abi/core/excluded-functions-fail-cleanly");
#endif
    RUN("c-abi/contract/null-pointer-with-length-is-an-error");
#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
    RUN("c-abi/vault/kdf-presets");
#endif
#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
    RUN("c-abi/contract/empty-success-is-not-null");
    RUN("c-abi/contract/drbg-and-fortuna-in-every-sodium-profile");
#endif
#if defined(CIPHERBIRD_HAS_SODIUM_CRYPTO) && defined(CIPHERBIRD_HAS_PQ) && defined(CIPHERBIRD_HAS_OPENSSL)
    RUN("c-abi/v2/xwing-suite2-session2-round-trips");
#endif
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    RUN("c-abi/fips/init-digest-gcm-envelope");
#else
    RUN("c-abi/fips/unavailable-outside-the-fips-profile");
#endif
    RUN("c-abi/init/failure-returns-nonzero");
}
