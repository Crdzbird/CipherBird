#include "test_framework.hpp"
#include "c_abi_v4.hpp"
#include "../bridge/cipherbird_c.h"
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <type_traits>
using namespace test;

namespace {

char* owned(const char* text) {
    char* p = static_cast<char*>(std::malloc(std::strlen(text) + 1));
    if (p) std::memcpy(p, text, std::strlen(text) + 1);
    return p;
}

template <class A, class... Rest>
constexpr bool all_distinct() {
    if constexpr (sizeof...(Rest) == 0) {
        return true;
    } else {
        return (!std::is_same_v<A, Rest> && ...) && all_distinct<Rest...>();
    }
}

}

static_assert(all_distinct<CryptoVaultHandle, CryptoEntropyHandle, CryptoStreamEncHandle,
                           CryptoStreamDecHandle, CryptoKeyringHandle, CryptoDrbgHandle,
                           CryptoFortunaHandle, CryptoLiveEntropyHandle, CryptoBlake3Handle,
                           CryptoNoiseHandle, CryptoSealedSealer, CryptoSealedOpener,
                           CryptoSession, CryptoSession2, CryptoHpkeContext, CryptoFipsEnvelope>(),
              "every handle family has its own type");
static_assert(std::is_pointer_v<CryptoSession2> && sizeof(CryptoSession2) == sizeof(void*),
              "a handle stays one pointer wide");
static_assert(!std::is_convertible_v<CryptoSession, CryptoSession2>,
              "a Session handle is not accepted where a Session v2 handle is expected");

TEST("c-abi/version/matches-header") {
    CHECK(std::string(cipherbird_version()) == CIPHERBIRD_VERSION_STRING);
    CHECK(std::string(CIPHERBIRD_VERSION_STRING) ==
          std::to_string(CIPHERBIRD_VERSION_MAJOR) + "." + std::to_string(CIPHERBIRD_VERSION_MINOR) +
              "." + std::to_string(CIPHERBIRD_VERSION_PATCH));
    CHECK(std::string(CIPHERBIRD_VERSION_STRING) == "4.0.0");
    CHECK(cipherbird_abi_version() == CIPHERBIRD_ABI_VERSION);
    CHECK(CIPHERBIRD_ABI_VERSION == 0x40000u);
    CHECK(cipherbird_abi_version() == 0x40000u);
    CHECK((cipherbird_abi_version() >> 16) == CIPHERBIRD_VERSION_MAJOR);
    CHECK((cipherbird_abi_version() & 0xFFFFu) == CIPHERBIRD_VERSION_MINOR);
}

TEST("c-abi/features/report-the-build") {
    REQUIRE_STATUS(cipherbird_init(), CIPHERBIRD_OK);
    const uint32_t f = cipherbird_features();
#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
    CHECK((f & CIPHERBIRD_FEATURE_CLASSIC) != 0);
    CHECK(((f & CIPHERBIRD_FEATURE_P256) != 0) == (cipherbird_p256_available() != 0));
#else
    CHECK((f & CIPHERBIRD_FEATURE_CLASSIC) == 0);
    CHECK((f & CIPHERBIRD_FEATURE_P256) == 0);
#endif
#ifdef CIPHERBIRD_HAS_STEGO
    CHECK((f & CIPHERBIRD_FEATURE_STEGO) != 0);
#else
    CHECK((f & CIPHERBIRD_FEATURE_STEGO) == 0);
#endif
#ifdef CIPHERBIRD_HAS_MEDIA_ENTROPY
    CHECK((f & CIPHERBIRD_FEATURE_MEDIA_ENTROPY) != 0);
#else
    CHECK((f & CIPHERBIRD_FEATURE_MEDIA_ENTROPY) == 0);
#endif
#ifdef CIPHERBIRD_HAS_PQ
    CHECK((f & CIPHERBIRD_FEATURE_PQ) != 0);
#else
    CHECK((f & CIPHERBIRD_FEATURE_PQ) == 0);
#endif
#ifdef CIPHERBIRD_PASETO_TEST_NONCE
    CHECK((f & CIPHERBIRD_FEATURE_TEST_HOOKS) != 0);
#else
    CHECK((f & CIPHERBIRD_FEATURE_TEST_HOOKS) == 0);
#endif
    CHECK(((f & CIPHERBIRD_FEATURE_FIPS) != 0) == (cipherbird_fips_available() == 1));
}

namespace {

/// The status cipherbird_fips_digest gives for an unknown hash selector: an
/// argument error in the fips profile, unavailable in every other.
constexpr CryptoStatus kBadFipsDigest =
#ifdef CIPHERBIRD_HAS_FIPS_PROVIDER
    CIPHERBIRD_E_ARGUMENT;
#else
    CIPHERBIRD_E_UNAVAILABLE;
#endif

}

TEST("c-abi/free/buffer-success-and-error") {
    REQUIRE_STATUS(cipherbird_init(), CIPHERBIRD_OK);
    CryptoBuffer ok{ nullptr, 0 };
    REQUIRE_STATUS(cipherbird_random_bytes(16, &ok), CIPHERBIRD_OK);
    REQUIRE(ok.data != nullptr);
    CHECK(ok.len == 16);
    cipherbird_buffer_free(&ok);
    CHECK(ok.data == nullptr);
    CHECK(ok.len == 0);
    cipherbird_buffer_free(&ok);
    CryptoBuffer bad{ nullptr, 0 };
    REQUIRE_STATUS(cipherbird_fips_digest(99, nullptr, 0, &bad), kBadFipsDigest);
    CHECK(v4::zeroed(bad));
    cipherbird_buffer_free(&bad);
    CHECK(v4::zeroed(bad));
    cipherbird_buffer_free(nullptr);
}

TEST("c-abi/free/structs-with-strings-reset-and-accept-null") {
    CryptoFileInspection fi{};
    fi.detail = owned("d");
    cipherbird_file_inspection_free(&fi);
    CHECK(fi.detail == nullptr);
    cipherbird_file_inspection_free(&fi);
    cipherbird_file_inspection_free(nullptr);

    CryptoHiddenDataReport hd{};
    hd.note = owned("n");
    cipherbird_hidden_data_report_free(&hd);
    CHECK(hd.note == nullptr);
    cipherbird_hidden_data_report_free(&hd);
    cipherbird_hidden_data_report_free(nullptr);

    CryptoHealthReport h1{};
    h1.longest_run = 3;
    cipherbird_health_report_free(&h1);
    cipherbird_health_report_free(nullptr);

    CryptoHealthReport2 h2{};
    h2.summary = owned("s");
    cipherbird_health_report2_free(&h2);
    CHECK(h2.summary == nullptr);
    cipherbird_health_report2_free(&h2);
    cipherbird_health_report2_free(nullptr);

    CryptoLiveFeedReport lf{};
    lf.reason = owned("r");
    cipherbird_live_feed_report_free(&lf);
    CHECK(lf.reason == nullptr);
    cipherbird_live_feed_report_free(&lf);
    cipherbird_live_feed_report_free(nullptr);

    CryptoLiveStatus ls{};
    ls.last_reason = owned("r");
    cipherbird_live_status_free(&ls);
    CHECK(ls.last_reason == nullptr);
    cipherbird_live_status_free(&ls);
    cipherbird_live_status_free(nullptr);
}

#ifdef CIPHERBIRD_HAS_STEGO
TEST("c-abi/free/file-inspection-from-the-engine") {
    REQUIRE_STATUS(cipherbird_init(), CIPHERBIRD_OK);
    const uint8_t junk[] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    CryptoFileInspection fi{};
    CHECK_STATUS(cipherbird_stego_inspect_bytes(junk, sizeof junk, CIPHERBIRD_MEDIA_PNG, &fi), CIPHERBIRD_OK);
    CHECK(fi.parses == 0);
    cipherbird_file_inspection_free(&fi);
    CHECK(fi.detail == nullptr);
}
#endif

/// A NULL out-parameter is an argument error, whatever kind of result the
/// function writes: bytes, a struct, a handle or a value.
TEST("c-abi/v4/null-out-is-an-argument-error") {
    REQUIRE_STATUS(cipherbird_init(), CIPHERBIRD_OK);
    CHECK_STATUS(cipherbird_random_bytes(16, nullptr), CIPHERBIRD_E_ARGUMENT);
    CHECK(v4::has_error());
    CHECK_STATUS(cipherbird_fips_status(nullptr), CIPHERBIRD_E_ARGUMENT);
#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
    const uint8_t msg[] = { 'm' };
    CHECK_STATUS(cipherbird_sha256(msg, sizeof msg, nullptr), CIPHERBIRD_E_ARGUMENT);
    CHECK_STATUS(cipherbird_ed25519_keygen(nullptr), CIPHERBIRD_E_ARGUMENT);
    CHECK_STATUS(cipherbird_keyring_create(nullptr), CIPHERBIRD_E_ARGUMENT);
    CryptoKeyringHandle kr = nullptr;
    REQUIRE_STATUS(cipherbird_keyring_create(&kr), CIPHERBIRD_OK);
    CHECK_STATUS(cipherbird_keyring_slot_type(kr, 0, nullptr), CIPHERBIRD_E_ARGUMENT);
    cipherbird_keyring_free(kr);
#endif
}

/// A failed call leaves its CryptoBuffer out as {NULL, 0}, whatever it held
/// before, so freeing it is always safe.
TEST("c-abi/v4/failed-call-zeroes-its-buffer") {
    REQUIRE_STATUS(cipherbird_init(), CIPHERBIRD_OK);
    uint8_t stale[4] = {};
    CryptoBuffer out{ stale, sizeof stale };
    CHECK(cipherbird_fips_digest(99, nullptr, 0, &out) != CIPHERBIRD_OK);
    CHECK(v4::zeroed(out));
    cipherbird_buffer_free(&out);
#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
    out = CryptoBuffer{ stale, sizeof stale };
    CHECK_STATUS(cipherbird_sha256(nullptr, 5, &out), CIPHERBIRD_E_ARGUMENT);
    CHECK(v4::zeroed(out));
    const uint8_t short_key[16] = {};
    out = CryptoBuffer{ stale, sizeof stale };
    CHECK_STATUS(cipherbird_xchacha20_encrypt(stale, sizeof stale, short_key, sizeof short_key, nullptr, 0, &out),
                 CIPHERBIRD_E_ARGUMENT);
    CHECK(v4::zeroed(out));
#endif
}

/// cipherbird_last_error() is "" after a success and holds a message after a
/// failure, and each thread has its own.
TEST("c-abi/v4/last-error-is-per-thread-and-cleared-by-success") {
    REQUIRE_STATUS(cipherbird_init(), CIPHERBIRD_OK);
    v4::Buf ok;
    REQUIRE_STATUS(cipherbird_random_bytes(8, ok.out()), CIPHERBIRD_OK);
    CHECK(cipherbird_last_error() != nullptr);
    CHECK(std::string(cipherbird_last_error()).empty());
    v4::Buf bad;
    REQUIRE(cipherbird_fips_digest(99, nullptr, 0, bad.out()) != CIPHERBIRD_OK);
    const std::string message = cipherbird_last_error();
    CHECK(!message.empty());

    std::string other_before = "unset";
    std::string other_after_failure;
    std::thread other([&] {
        other_before = cipherbird_last_error();
        CryptoBuffer b{ nullptr, 0 };
        (void)cipherbird_random_bytes(4, nullptr);
        other_after_failure = cipherbird_last_error();
        (void)cipherbird_random_bytes(4, &b);
        cipherbird_buffer_free(&b);
    });
    other.join();
    CHECK(other_before.empty());
    CHECK(!other_after_failure.empty());
    CHECK(std::string(cipherbird_last_error()) == message);

    REQUIRE_STATUS(cipherbird_random_bytes(8, ok.out()), CIPHERBIRD_OK);
    CHECK(std::string(cipherbird_last_error()).empty());
}

TEST("c-abi/v4/status-names") {
    CHECK(std::string(cipherbird_status_name(CIPHERBIRD_OK)) == "CIPHERBIRD_OK");
    CHECK(std::string(cipherbird_status_name(CIPHERBIRD_E_ARGUMENT)) == "CIPHERBIRD_E_ARGUMENT");
    CHECK(std::string(cipherbird_status_name(CIPHERBIRD_E_VERIFY)) == "CIPHERBIRD_E_VERIFY");
    CHECK(std::string(cipherbird_status_name(CIPHERBIRD_E_FORMAT)) == "CIPHERBIRD_E_FORMAT");
    CHECK(std::string(cipherbird_status_name(CIPHERBIRD_E_UNAVAILABLE)) == "CIPHERBIRD_E_UNAVAILABLE");
    CHECK(std::string(cipherbird_status_name(CIPHERBIRD_E_NOMEM)) == "CIPHERBIRD_E_NOMEM");
    CHECK(std::string(cipherbird_status_name(CIPHERBIRD_E_BUFFER)) == "CIPHERBIRD_E_BUFFER");
    CHECK(std::string(cipherbird_status_name(CIPHERBIRD_E_STATE)) == "CIPHERBIRD_E_STATE");
    CHECK(std::string(cipherbird_status_name(CIPHERBIRD_E_IO)) == "CIPHERBIRD_E_IO");
    CHECK(std::string(cipherbird_status_name(CIPHERBIRD_E_LIMIT)) == "CIPHERBIRD_E_LIMIT");
    CHECK(std::string(cipherbird_status_name(CIPHERBIRD_E_FAILED)) == "CIPHERBIRD_E_FAILED");
    CHECK(std::string(cipherbird_status_name(CIPHERBIRD_E_INTERNAL)) == "CIPHERBIRD_E_INTERNAL");
    CHECK(std::string(cipherbird_status_name(999)) == "CIPHERBIRD_E_UNKNOWN");
    CHECK(std::string(cipherbird_status_name(-1)) == "CIPHERBIRD_E_UNKNOWN");
    CHECK(std::string(cipherbird_status_name(12)) == "CIPHERBIRD_E_UNKNOWN");
}

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
/// A check that does not hold is CIPHERBIRD_E_VERIFY; a check that cannot be
/// made, such as one under a key of the wrong length, is another code.
TEST("c-abi/v4/verify-failure-is-not-an-argument-error") {
    REQUIRE_STATUS(cipherbird_init(), CIPHERBIRD_OK);
    const uint8_t msg[] = { 'p', 'a', 'y' };
    CryptoKeyPair ed{};
    REQUIRE_STATUS(cipherbird_ed25519_keygen(&ed), CIPHERBIRD_OK);
    v4::Buf sig;
    REQUIRE_STATUS(cipherbird_ed25519_sign(msg, sizeof msg, ed.secret_key.data, ed.secret_key.len, sig.out()),
                   CIPHERBIRD_OK);
    CHECK_STATUS(cipherbird_ed25519_verify(msg, sizeof msg, sig.data(), sig.size(), ed.public_key.data,
                                           ed.public_key.len),
                 CIPHERBIRD_OK);
    CHECK(std::string(cipherbird_last_error()).empty());
    std::vector<uint8_t> corrupt = sig.vec();
    corrupt[0] ^= 0x01;
    CHECK_STATUS(cipherbird_ed25519_verify(msg, sizeof msg, corrupt.data(), corrupt.size(), ed.public_key.data,
                                           ed.public_key.len),
                 CIPHERBIRD_E_VERIFY);
    CHECK(v4::has_error());
    cipherbird_keypair_free(&ed);
#ifdef CIPHERBIRD_HAS_PQ
    CryptoKeyPair dsa{};
    REQUIRE_STATUS(cipherbird_ml_dsa_keygen(CIPHERBIRD_ML_DSA_65, &dsa), CIPHERBIRD_OK);
    v4::Buf dsig;
    REQUIRE_STATUS(cipherbird_ml_dsa_sign(msg, sizeof msg, dsa.secret_key.data, dsa.secret_key.len,
                                          CIPHERBIRD_ML_DSA_65, dsig.out()),
                   CIPHERBIRD_OK);
    CHECK_STATUS(cipherbird_ml_dsa_verify(msg, sizeof msg, dsig.data(), dsig.size(), dsa.public_key.data,
                                          dsa.public_key.len, CIPHERBIRD_ML_DSA_65),
                 CIPHERBIRD_OK);
    std::vector<uint8_t> dcorrupt = dsig.vec();
    dcorrupt[dcorrupt.size() / 2] ^= 0x01;
    CHECK_STATUS(cipherbird_ml_dsa_verify(msg, sizeof msg, dcorrupt.data(), dcorrupt.size(), dsa.public_key.data,
                                          dsa.public_key.len, CIPHERBIRD_ML_DSA_65),
                 CIPHERBIRD_E_VERIFY);
    CHECK_STATUS(cipherbird_ml_dsa_verify(msg, sizeof msg, dsig.data(), dsig.size(), dsa.public_key.data,
                                          dsa.public_key.len - 1, CIPHERBIRD_ML_DSA_65),
                 CIPHERBIRD_E_ARGUMENT);
    CHECK(v4::has_error());
    cipherbird_keypair_free(&dsa);
#endif
}
#endif

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
TEST("c-abi/v4/short-scalars-are-argument-errors") {
    const uint8_t short3[3] = {1, 2, 3};
    const uint8_t full[32] = {7};
    CryptoFrostCommit fc;
    CHECK_STATUS(cipherbird_frost_commit_with_nonces(1, short3, sizeof short3, full, sizeof full, &fc),
                 CIPHERBIRD_E_ARGUMENT);
    CHECK_STATUS(cipherbird_frost_commit_with_nonces(1, full, sizeof full, short3, sizeof short3, &fc),
                 CIPHERBIRD_E_ARGUMENT);
#ifdef CIPHERBIRD_HAS_BLS
    const uint8_t* nyms[1] = {full};
    const size_t nym_lens[1] = {sizeof full};
    v4::Buf secrets;
    CHECK_STATUS(cipherbird_bbs_finalize_nym_secrets(nyms, nym_lens, 1, short3, sizeof short3, secrets.out()),
                 CIPHERBIRD_E_ARGUMENT);
    const uint8_t* short_nyms[1] = {short3};
    const size_t short_lens[1] = {sizeof short3};
    v4::Buf blind, commit;
    CHECK_STATUS(cipherbird_bbs_commit_with_nym(nullptr, nullptr, 0, short_nyms, short_lens, 1, blind.out(),
                                                commit.out()),
                 CIPHERBIRD_E_ARGUMENT);
    CHECK_STATUS(cipherbird_bbs_finalize_nym_secrets(nyms, nym_lens, 1, full, sizeof full, secrets.out()),
                 CIPHERBIRD_OK);
#endif
}
#endif

void run_tests_c_abi_surface() {
    RUN("c-abi/version/matches-header");
    RUN("c-abi/features/report-the-build");
    RUN("c-abi/free/buffer-success-and-error");
    RUN("c-abi/free/structs-with-strings-reset-and-accept-null");
#ifdef CIPHERBIRD_HAS_STEGO
    RUN("c-abi/free/file-inspection-from-the-engine");
#endif
    RUN("c-abi/v4/null-out-is-an-argument-error");
    RUN("c-abi/v4/failed-call-zeroes-its-buffer");
    RUN("c-abi/v4/last-error-is-per-thread-and-cleared-by-success");
    RUN("c-abi/v4/status-names");
#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
    RUN("c-abi/v4/verify-failure-is-not-an-argument-error");
    RUN("c-abi/v4/short-scalars-are-argument-errors");
#endif
}
