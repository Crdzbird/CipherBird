#include "test_framework.hpp"
#include "c_abi_v4.hpp"
#include "../bridge/cipherbird_c.h"
#include <stdexcept>
#include <string>
#include <vector>
using namespace test;
using v4::take;
using v4::take_ok;

extern void (*cipherbird_testing_init_override)(void);

TEST("c-abi/init/success-returns-zero") {
    CHECK_STATUS(cipherbird_init(), CIPHERBIRD_OK);
    CHECK_STATUS(cipherbird_init(), CIPHERBIRD_OK);
    CHECK(std::string(cipherbird_last_error()).empty());
}

TEST("c-abi/init/failure-returns-nonzero") {
    cipherbird_testing_init_override = [] { throw std::runtime_error("forced sodium_init failure"); };
    CryptoStatus rc = cipherbird_init();
    const std::string message = cipherbird_last_error();
    cipherbird_testing_init_override = nullptr;
    CHECK(rc != CIPHERBIRD_OK);
    CHECK(rc == CIPHERBIRD_E_FAILED);
    CHECK(message == "forced sodium_init failure");
    CHECK_STATUS(cipherbird_init(), CIPHERBIRD_OK);
    CHECK(std::string(cipherbird_last_error()).empty());
}

/// A share record claiming a length near 2^32 must be refused by the parser;
/// on a 32-bit size_t the old offset addition wrapped past the check.
#if defined(CIPHERBIRD_HAS_NATIVE_COMBINERS) && defined(CIPHERBIRD_HAS_MEDIA_ENTROPY)
TEST("c-abi/threshold/share-length-near-u32-max-rejected") {
    REQUIRE_STATUS(cipherbird_init(), CIPHERBIRD_OK);
    const uint8_t pt[] = { 1, 2, 3 };
    v4::Buf shares, env;
    REQUIRE_STATUS(cipherbird_suite_seal_threshold(pt, sizeof pt, 3, 2, nullptr, 0, shares.out(), env.out()),
                   CIPHERBIRD_OK);
    REQUIRE(shares.data() != nullptr && shares.size() > 5);
    std::vector<uint8_t> forged = shares.vec();
    forged[1] = 0xff; forged[2] = 0xff; forged[3] = 0xff; forged[4] = 0xff;
    v4::Buf r;
    CHECK_STATUS(cipherbird_suite_open_threshold(env.data(), env.size(), forged.data(), forged.size(),
                                                 nullptr, 0, r.out()),
                 CIPHERBIRD_E_FORMAT);
    CHECK(v4::zeroed(r.b));
    CHECK(v4::has_error());
}

#endif

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
TEST("c-abi/keyring/hardware-slot-functions") {
    REQUIRE_STATUS(cipherbird_init(), CIPHERBIRD_OK);
    CryptoKeyringHandle kr = nullptr;
    REQUIRE_STATUS(cipherbird_keyring_create(&kr), CIPHERBIRD_OK);
    REQUIRE(kr != nullptr);
    const uint8_t id[] = { 'k', '1' };
    v4::Buf factor;
    REQUIRE_STATUS(cipherbird_keyring_add_hardware_slot(kr, id, sizeof id, factor.out()), CIPHERBIRD_OK);
    CHECK(factor.size() == 32);
    int type = -1;
    CHECK_STATUS(cipherbird_keyring_slot_type(kr, 0, &type), CIPHERBIRD_OK);
    CHECK(type == CIPHERBIRD_SLOT_HARDWARE);
    CHECK_STATUS(cipherbird_keyring_slot_type(kr, 1, &type), CIPHERBIRD_E_ARGUMENT);
    CHECK(type == 0);
    const uint8_t blob[] = { 9, 9, 9, 9 };
    CHECK_STATUS(cipherbird_keyring_set_hardware_blob(kr, 0, blob, sizeof blob), CIPHERBIRD_OK);
    CHECK_STATUS(cipherbird_keyring_set_hardware_blob(kr, 1, blob, sizeof blob), CIPHERBIRD_E_ARGUMENT);
    v4::Buf out_id, out_blob;
    CHECK_STATUS(cipherbird_keyring_hardware_slot(kr, 0, out_id.out(), out_blob.out()), CIPHERBIRD_OK);
    CHECK(out_id.size() == 2 && out_blob.size() == 4);
    v4::Buf ser;
    REQUIRE_STATUS(cipherbird_keyring_serialise(kr, ser.out()), CIPHERBIRD_OK);
    CryptoKeyringHandle loaded = nullptr;
    REQUIRE_STATUS(cipherbird_keyring_deserialise(ser.data(), ser.size(), &loaded), CIPHERBIRD_OK);
    REQUIRE(loaded != nullptr);
    v4::Buf master;
    CHECK_STATUS(cipherbird_keyring_unlock_with_hardware(loaded, 0, factor.data(), factor.size(), master.out()),
                 CIPHERBIRD_OK);
    CHECK(master.size() == 32);
    v4::Buf bad;
    CHECK_STATUS(cipherbird_keyring_unlock_with_hardware(loaded, 0, blob, sizeof blob, bad.out()),
                 CIPHERBIRD_E_VERIFY);
    CHECK(v4::zeroed(bad.b));
    CHECK(v4::has_error());
    cipherbird_keyring_free(loaded);
    cipherbird_keyring_free(kr);
}

#endif

#if defined(CIPHERBIRD_HAS_SODIUM_CRYPTO) && defined(CIPHERBIRD_HAS_PQ) && defined(CIPHERBIRD_HAS_OPENSSL)
namespace {
CryptoKeyPair& bob_identity() {
    static CryptoKeyPair kp = [] {
        CryptoKeyPair k{};
        if (cipherbird_hybrid_sig_keygen(&k) != CIPHERBIRD_OK)
            throw std::runtime_error(std::string("hybrid_sig_keygen: ") + cipherbird_last_error());
        return k;
    }();
    return kp;
}
const uint8_t* bob_id_public() { return bob_identity().public_key.data; }
size_t bob_id_public_len() { return bob_identity().public_key.len; }
const uint8_t* bob_id_secret() { return bob_identity().secret_key.data; }
size_t bob_id_secret_len() { return bob_identity().secret_key.len; }
}
#endif

namespace {
std::vector<uint8_t> txt(const char* s) { std::string t(s); return { t.begin(), t.end() }; }
}

#if defined(CIPHERBIRD_HAS_SODIUM_CRYPTO) && defined(CIPHERBIRD_HAS_PQ) && defined(CIPHERBIRD_HAS_OPENSSL)
TEST("c-abi/v2/xwing-suite2-session2-round-trips") {
    CryptoKeyPair bob{};
    REQUIRE_STATUS(cipherbird_xwing_keygen(&bob), CIPHERBIRD_OK);
    REQUIRE(bob.public_key.len == 1216 && bob.secret_key.len == 32);
    CryptoKemEncapsResult enc{};
    REQUIRE_STATUS(cipherbird_xwing_encapsulate(bob.public_key.data, bob.public_key.len, &enc), CIPHERBIRD_OK);
    REQUIRE(enc.ciphertext.len == 1120);
    CryptoBuffer b{};
    auto ss = take_ok(cipherbird_xwing_decapsulate(enc.ciphertext.data, enc.ciphertext.len,
                                                   bob.secret_key.data, bob.secret_key.len, &b), b);
    CHECK(ss == take(enc.shared_secret));
    cipherbird_kem_encaps_free(&enc);

    CryptoKeyPair alice{};
    REQUIRE_STATUS(cipherbird_hybrid_sig_keygen(&alice), CIPHERBIRD_OK);
    auto pt = txt("wire 100 EUR");
    auto aad = txt("ctx");
    auto env = take_ok(cipherbird_suite2_seal(pt.data(), pt.size(), bob.public_key.data, bob.public_key.len,
        alice.secret_key.data, alice.secret_key.len, aad.data(), aad.size(), CIPHERBIRD_SUITE2_XWING_SIG, &b), b);
    int suite = -1;
    CHECK_STATUS(cipherbird_suite2_suite_of(env.data(), env.size(), &suite), CIPHERBIRD_OK);
    CHECK(suite == CIPHERBIRD_SUITE2_XWING_SIG);
    auto opened = take_ok(cipherbird_suite2_open(env.data(), env.size(), bob.secret_key.data, bob.secret_key.len,
        bob.public_key.data, bob.public_key.len, alice.public_key.data, alice.public_key.len,
        aad.data(), aad.size(), &b), b);
    CHECK(opened == pt);
    v4::Buf wrong;
    CHECK_STATUS(cipherbird_suite2_open(env.data(), env.size(), bob.secret_key.data, bob.secret_key.len,
        bob.public_key.data, bob.public_key.len, alice.public_key.data, alice.public_key.len, nullptr, 0,
        wrong.out()), CIPHERBIRD_E_VERIFY);
    CHECK(v4::zeroed(wrong.b));
    CHECK(v4::has_error());

    CryptoKeyPair prekey{};
    REQUIRE_STATUS(cipherbird_session2_generate_prekey(alice.secret_key.data, alice.secret_key.len, &prekey),
                   CIPHERBIRD_OK);
    REQUIRE(prekey.public_key.len > 1216 && prekey.secret_key.len == 32);
    auto kem_pub = take_ok(cipherbird_session2_verify_prekey(prekey.public_key.data, prekey.public_key.len,
        alice.public_key.data, alice.public_key.len, &b), b);
    CHECK(kem_pub.size() == 1216);
    CryptoSession2 initiator = nullptr;
    REQUIRE_STATUS(cipherbird_session2_initiate(prekey.public_key.data, prekey.public_key.len,
        alice.public_key.data, alice.public_key.len, bob_id_public(), bob_id_public_len(), bob_id_secret(),
        bob_id_secret_len(), &initiator), CIPHERBIRD_OK);
    REQUIRE(initiator != nullptr);
    auto hs = take_ok(cipherbird_session2_handshake(initiator, &b), b);
    auto claimed = take_ok(cipherbird_session2_claimed_initiator(hs.data(), hs.size(), &b), b);
    CHECK(claimed == std::vector<uint8_t>(bob_id_public(), bob_id_public() + bob_id_public_len()));
    CryptoSession2 responder = nullptr;
    REQUIRE_STATUS(cipherbird_session2_accept(hs.data(), hs.size(), prekey.public_key.data, prekey.public_key.len,
        prekey.secret_key.data, prekey.secret_key.len, alice.public_key.data, alice.public_key.len,
        alice.secret_key.data, alice.secret_key.len, claimed.data(), claimed.size(), &responder), CIPHERBIRD_OK);
    REQUIRE(responder != nullptr);
    auto m = take_ok(cipherbird_session2_encrypt(initiator, pt.data(), pt.size(), nullptr, 0, &b), b);
    CHECK(take_ok(cipherbird_session2_decrypt(responder, m.data(), m.size(), nullptr, 0, &b), b) == pt);
    auto reply = take_ok(cipherbird_session2_encrypt(responder, aad.data(), aad.size(), nullptr, 0, &b), b);
    CHECK(take_ok(cipherbird_session2_decrypt(initiator, reply.data(), reply.size(), nullptr, 0, &b), b) == aad);
    CryptoSession2 stranger = nullptr;
    CHECK_STATUS(cipherbird_session2_accept(hs.data(), hs.size(), prekey.public_key.data, prekey.public_key.len,
        prekey.secret_key.data, prekey.secret_key.len, alice.public_key.data, alice.public_key.len,
        alice.secret_key.data, alice.secret_key.len, alice.public_key.data, alice.public_key.len, &stranger),
        CIPHERBIRD_E_VERIFY);
    CHECK(stranger == nullptr);
    CHECK(v4::has_error());
    cipherbird_session2_free(initiator); cipherbird_session2_free(responder);
    cipherbird_keypair_free(&bob); cipherbird_keypair_free(&alice); cipherbird_keypair_free(&prekey);
    CHECK(cipherbird_hpke_kem_available(0x647A) == 1);
    CryptoKeyPair hk{};
    REQUIRE_STATUS(cipherbird_hpke_keygen_kem(0x0041, &hk), CIPHERBIRD_OK);
    REQUIRE(hk.public_key.len == 1184 && hk.secret_key.len == 64);
    v4::Buf henc;
    CryptoHpkeContext s_ctx = nullptr;
    REQUIRE_STATUS(cipherbird_hpke_setup_s_kem(0x0041, 0, 1, 0, hk.public_key.data, hk.public_key.len,
        nullptr, 0, nullptr, 0, nullptr, 0, nullptr, 0, henc.out(), &s_ctx), CIPHERBIRD_OK);
    REQUIRE(s_ctx != nullptr && henc.size() == 1088);
    CryptoHpkeContext r_ctx = nullptr;
    REQUIRE_STATUS(cipherbird_hpke_setup_r_kem(0x0041, 0, 1, 0, henc.data(), henc.size(), hk.secret_key.data,
        hk.secret_key.len, nullptr, 0, nullptr, 0, nullptr, 0, nullptr, 0, &r_ctx), CIPHERBIRD_OK);
    REQUIRE(r_ctx != nullptr);
    auto hct = take_ok(cipherbird_hpke_seal(s_ctx, nullptr, 0, pt.data(), pt.size(), &b), b);
    CHECK(take_ok(cipherbird_hpke_open(r_ctx, nullptr, 0, hct.data(), hct.size(), &b), b) == pt);
    cipherbird_hpke_context_free(s_ctx); cipherbird_hpke_context_free(r_ctx);
    cipherbird_keypair_free(&hk);
}
#endif

#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
TEST("c-abi/fips/init-digest-gcm-envelope") {
    CHECK(cipherbird_fips_available() == 1);
    REQUIRE_STATUS(cipherbird_fips_init(nullptr, nullptr), CIPHERBIRD_OK);
    CryptoFipsStatus st{};
    REQUIRE_STATUS(cipherbird_fips_status(&st), CIPHERBIRD_OK);
    CHECK(st.loaded == 1 && st.self_tests_passed == 1 && st.approved_mode == 1);
    std::string pname(st.provider_name ? st.provider_name : "");
    CHECK(pname.find("fips") != std::string::npos || pname.find("FIPS") != std::string::npos);
    CHECK(std::string(st.provider_version ? st.provider_version : "") == "3.5.9");
    cipherbird_fips_status_free(&st);
    auto abc = txt("abc");
    CryptoBuffer b{};
    auto d = take_ok(cipherbird_fips_digest(0, abc.data(), abc.size(), &b), b);
    CHECK(d.size() == 32 && d[0] == 0xba && d[31] == 0xad);
    auto key = take_ok(cipherbird_fips_random(32, &b), b);
    auto wire = take_ok(cipherbird_fips_aes_gcm_encrypt(key.data(), key.size(), abc.data(), abc.size(),
                                                        nullptr, 0, &b), b);
    CHECK(take_ok(cipherbird_fips_aes_gcm_decrypt(key.data(), key.size(), wire.data(), wire.size(),
                                                  nullptr, 0, &b), b) == abc);
    CryptoFipsEnvelope env = nullptr;
    REQUIRE_STATUS(cipherbird_fips_envelope_create(&env), CIPHERBIRD_OK);
    REQUIRE(env != nullptr);
    auto pass = txt("correct horse battery staple");
    REQUIRE_STATUS(cipherbird_fips_envelope_add_passphrase_slot(env, pass.data(), pass.size(), 1000), CIPHERBIRD_OK);
    auto blob = take_ok(cipherbird_fips_envelope_serialise(env, &b), b);
    cipherbird_fips_envelope_free(env);
    CryptoFipsEnvelope env2 = nullptr;
    REQUIRE_STATUS(cipherbird_fips_envelope_deserialise(blob.data(), blob.size(), &env2), CIPHERBIRD_OK);
    REQUIRE(env2 != nullptr);
    CHECK(cipherbird_fips_envelope_slot_count(env2) == 1);
    auto master = take_ok(cipherbird_fips_envelope_unlock_with_passphrase(env2, pass.data(), pass.size(), &b), b);
    CHECK(master.size() == 32);
    cipherbird_fips_envelope_free(env2);
    CryptoKeyPair kp{};
    REQUIRE_STATUS(cipherbird_fips_p256_keygen(&kp), CIPHERBIRD_OK);
    REQUIRE(kp.public_key.len == 65);
    v4::Buf enc;
    auto ct = take_ok(cipherbird_fips_hpke_p256_seal(kp.public_key.data, kp.public_key.len, nullptr, 0, nullptr, 0,
                                                     abc.data(), abc.size(), enc.out(), &b), b);
    CHECK(take_ok(cipherbird_fips_hpke_p256_open(enc.data(), enc.size(), kp.secret_key.data, kp.secret_key.len,
        kp.public_key.data, kp.public_key.len, nullptr, 0, nullptr, 0, ct.data(), ct.size(), &b), b) == abc);
    cipherbird_keypair_free(&kp);
    CryptoKeyPair xw{};
    CHECK_STATUS(cipherbird_xwing_keygen(&xw), CIPHERBIRD_E_UNAVAILABLE);
    CHECK(xw.public_key.len == 0 && xw.public_key.data == nullptr);
    cipherbird_keypair_free(&xw);
}
#else
TEST("c-abi/fips/unavailable-outside-the-fips-profile") {
    CHECK(cipherbird_fips_available() == 0);
    v4::Buf r;
    CHECK_STATUS(cipherbird_fips_digest(0, nullptr, 0, r.out()), CIPHERBIRD_E_UNAVAILABLE);
    CHECK(v4::zeroed(r.b));
    CHECK(v4::has_error());
    CryptoFipsStatus st{};
    st.loaded = 7;
    CHECK_STATUS(cipherbird_fips_status(&st), CIPHERBIRD_E_UNAVAILABLE);
    CHECK(st.loaded == 0);
    CHECK(st.provider_name == nullptr);
    cipherbird_fips_status_free(&st);
}
#endif

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
TEST("c-abi/vault/create-rejects-short-master-key") {
    REQUIRE_STATUS(cipherbird_init(), CIPHERBIRD_OK);
    std::vector<uint8_t> key(32, 0x42);
    CryptoVaultHandle bad = nullptr;
    CHECK_STATUS(cipherbird_vault_create(nullptr, 32, 0, &bad), CIPHERBIRD_E_ARGUMENT);
    CHECK(bad == nullptr);
    CHECK_STATUS(cipherbird_vault_create(key.data(), 0, 0, &bad), CIPHERBIRD_E_ARGUMENT);
    CHECK(bad == nullptr);
    CHECK_STATUS(cipherbird_vault_create(key.data(), 5, 0, &bad), CIPHERBIRD_E_ARGUMENT);
    CHECK(bad == nullptr);
    CHECK_STATUS(cipherbird_vault_create(key.data(), 31, 0, &bad), CIPHERBIRD_E_ARGUMENT);
    CHECK(bad == nullptr);
    CHECK(v4::has_error());
    CryptoVaultHandle v = nullptr;
    CHECK_STATUS(cipherbird_vault_create(key.data(), 32, 0, &v), CIPHERBIRD_OK);
    CHECK(v != nullptr);
    cipherbird_vault_free(v);
    key.resize(64, 0x24);
    CryptoVaultHandle w = nullptr;
    CHECK_STATUS(cipherbird_vault_create(key.data(), key.size(), 0, &w), CIPHERBIRD_OK);
    CHECK(w != nullptr);
    cipherbird_vault_free(w);
}
#endif

/// A NULL pointer with a non-zero length is an argument error, not a read
/// through NULL.
TEST("c-abi/contract/null-pointer-with-length-is-an-error") {
    REQUIRE_STATUS(cipherbird_init(), CIPHERBIRD_OK);
    const uint8_t same[5] = { 1, 2, 3, 4, 5 };
    CHECK_STATUS(cipherbird_secure_equal(nullptr, 5, same, sizeof same), CIPHERBIRD_E_ARGUMENT);
    CHECK_STATUS(cipherbird_secure_equal(same, sizeof same, same, sizeof same), CIPHERBIRD_OK);
#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
    CryptoBuffer r{ reinterpret_cast<uint8_t*>(0x1), 99 };
    REQUIRE_STATUS(cipherbird_sha256(nullptr, 5, &r), CIPHERBIRD_E_ARGUMENT);
    CHECK(std::string(cipherbird_last_error()).find("invalid argument") != std::string::npos);
    CHECK(v4::zeroed(r));
    v4::Buf empty;
    CHECK_STATUS(cipherbird_sha256(nullptr, 0, empty.out()), CIPHERBIRD_OK);
    CHECK(empty.size() == 32);
#endif
}

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
/// A successful empty result still carries a non-NULL buffer, so NULL data
/// always means an error.
TEST("c-abi/contract/empty-success-is-not-null") {
    REQUIRE_STATUS(cipherbird_init(), CIPHERBIRD_OK);
    uint8_t key[32] = {};
    v4::Buf box;
    REQUIRE_STATUS(cipherbird_xchacha20_encrypt(nullptr, 0, key, sizeof key, nullptr, 0, box.out()), CIPHERBIRD_OK);
    v4::Buf pt;
    REQUIRE_STATUS(cipherbird_xchacha20_decrypt(box.data(), box.size(), key, sizeof key, nullptr, 0, pt.out()),
                   CIPHERBIRD_OK);
    CHECK(pt.data() != nullptr);
    CHECK(pt.size() == 0);
}

/// HMAC-DRBG and Fortuna are in every profile with libsodium, the bank
/// profile included.
TEST("c-abi/contract/drbg-and-fortuna-in-every-sodium-profile") {
    REQUIRE_STATUS(cipherbird_init(), CIPHERBIRD_OK);
    uint8_t entropy[48] = {};
    CryptoDrbgHandle d = nullptr;
    REQUIRE_STATUS(cipherbird_drbg_instantiate(entropy, sizeof entropy, nullptr, 0, nullptr, 0, &d), CIPHERBIRD_OK);
    REQUIRE(d != nullptr);
    CHECK(std::string(cipherbird_last_error()).empty());
    v4::Buf out;
    CHECK_STATUS(cipherbird_drbg_generate(d, 16, nullptr, 0, out.out()), CIPHERBIRD_OK);
    CHECK(out.size() == 16);
    cipherbird_drbg_free(d);
    CryptoFortunaHandle f = nullptr;
    REQUIRE_STATUS(cipherbird_fortuna_new(&f), CIPHERBIRD_OK);
    REQUIRE(f != nullptr);
    CHECK_STATUS(cipherbird_fortuna_add_entropy(f, 0, nullptr, 7), CIPHERBIRD_E_ARGUMENT);
    cipherbird_fortuna_free(f);
}
#endif

#ifdef CIPHERBIRD_PROFILE_CORE
/// The core profile exports every function of the header; the ones it
/// compiles out fail with a clear message instead of a missing symbol.
TEST("c-abi/core/excluded-functions-fail-cleanly") {
    REQUIRE_STATUS(cipherbird_init(), CIPHERBIRD_OK);
    const uint8_t payload[] = { 1, 2, 3 };
    CHECK_STATUS(cipherbird_stego_embed("in.ppm", payload, sizeof payload, "out.ppm"), CIPHERBIRD_E_UNAVAILABLE);
    CHECK(std::string(cipherbird_last_error()) == "not available in the core profile");
    CryptoEntropyHandle e = nullptr;
    CHECK_STATUS(cipherbird_entropy_from_file("x.png", &e), CIPHERBIRD_E_UNAVAILABLE);
    CHECK(e == nullptr);
    CHECK(v4::has_error());
    CryptoHealthReport h{};
    CHECK_STATUS(cipherbird_entropy_assess_file_health("x.png", 0, &h), CIPHERBIRD_E_UNAVAILABLE);
    CHECK(v4::has_error());
    cipherbird_health_report_free(&h);
    size_t capacity = 99;
    CHECK_STATUS(cipherbird_stego_capacity("x.png", &capacity), CIPHERBIRD_E_UNAVAILABLE);
    CHECK(capacity == 0);
}
#endif

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
/// The no-Argon2 preset round-trips, unknown presets are refused, and a
/// passphrase slot refuses the no-Argon2 preset and unknown presets.
TEST("c-abi/vault/kdf-presets") {
    REQUIRE_STATUS(cipherbird_init(), CIPHERBIRD_OK);
    uint8_t key[32];
    for (int i = 0; i < 32; ++i) key[i] = uint8_t(i * 7 + 1);
    const uint8_t msg[] = { 'h', 'i' };
    CryptoVaultHandle fast = nullptr;
    CryptoVaultHandle slow = nullptr;
    REQUIRE_STATUS(cipherbird_vault_create(key, sizeof key, CIPHERBIRD_KDF_WITHOUT_ARGON2, &fast), CIPHERBIRD_OK);
    REQUIRE_STATUS(cipherbird_vault_create(key, sizeof key, CIPHERBIRD_KDF_INTERACTIVE, &slow), CIPHERBIRD_OK);
    REQUIRE(fast != nullptr);
    REQUIRE(slow != nullptr);
    CryptoVaultHandle bad = nullptr;
    CHECK_STATUS(cipherbird_vault_create(key, sizeof key, 3, &bad), CIPHERBIRD_E_ARGUMENT);
    CHECK(bad == nullptr);
    CHECK_STATUS(cipherbird_vault_create(key, sizeof key, -1, &bad), CIPHERBIRD_E_ARGUMENT);
    CHECK(bad == nullptr);
    CryptoPacket pkt{};
    REQUIRE_STATUS(cipherbird_vault_seal(fast, msg, sizeof msg, "ctx", &pkt), CIPHERBIRD_OK);
    v4::Buf opened;
    REQUIRE_STATUS(cipherbird_vault_open(fast, &pkt, "ctx", opened.out()), CIPHERBIRD_OK);
    CHECK(opened.size() == sizeof msg);
    v4::Buf cross;
    CHECK_STATUS(cipherbird_vault_open(slow, &pkt, "ctx", cross.out()), CIPHERBIRD_E_VERIFY);
    CHECK(v4::zeroed(cross.b));
    cipherbird_packet_free(&pkt);
    cipherbird_vault_free(fast);
    cipherbird_vault_free(slow);

    CryptoKeyringHandle kr = nullptr;
    REQUIRE_STATUS(cipherbird_keyring_create(&kr), CIPHERBIRD_OK);
    REQUIRE(kr != nullptr);
    CHECK_STATUS(cipherbird_keyring_add_passphrase_slot(kr, "pw", CIPHERBIRD_KDF_WITHOUT_ARGON2),
                 CIPHERBIRD_E_ARGUMENT);
    CHECK_STATUS(cipherbird_keyring_add_passphrase_slot(kr, "pw", 7), CIPHERBIRD_E_ARGUMENT);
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
