#include "test_framework.hpp"
#include "../bridge/cipherbird_c.h"
#include <cstdlib>
#include <cstring>
#include <string>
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
    CHECK(cipherbird_abi_version() == CIPHERBIRD_ABI_VERSION);
    CHECK((cipherbird_abi_version() >> 16) == CIPHERBIRD_VERSION_MAJOR);
    CHECK((cipherbird_abi_version() & 0xFFFFu) == CIPHERBIRD_VERSION_MINOR);
}

TEST("c-abi/features/report-the-build") {
    REQUIRE(cipherbird_init() == 0);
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

TEST("c-abi/free/buffer-result-success-and-error") {
    REQUIRE(cipherbird_init() == 0);
    auto ok = cipherbird_random_bytes(16);
    REQUIRE(ok.error == nullptr);
    REQUIRE(ok.buf.data != nullptr);
    cipherbird_buffer_result_free(&ok);
    CHECK(ok.buf.data == nullptr);
    CHECK(ok.buf.len == 0);
    cipherbird_buffer_result_free(&ok);
    auto bad = cipherbird_fips_digest(99, nullptr, 0);
    REQUIRE(bad.error != nullptr);
    cipherbird_buffer_result_free(&bad);
    CHECK(bad.error == nullptr);
    CHECK(bad.buf.data == nullptr);
    cipherbird_buffer_result_free(&bad);
    cipherbird_buffer_result_free(nullptr);
}

TEST("c-abi/free/structs-with-strings-reset-and-accept-null") {
    CryptoResult r{ 0, owned("e") };
    cipherbird_result_free(&r);
    CHECK(r.error == nullptr);
    cipherbird_result_free(&r);
    cipherbird_result_free(nullptr);

    CryptoFileInspection fi{};
    fi.detail = owned("d");
    fi.error = owned("e");
    cipherbird_file_inspection_free(&fi);
    CHECK(fi.detail == nullptr);
    CHECK(fi.error == nullptr);
    cipherbird_file_inspection_free(nullptr);

    CryptoHiddenDataReport hd{};
    hd.note = owned("n");
    hd.error = owned("e");
    cipherbird_hidden_data_report_free(&hd);
    CHECK(hd.note == nullptr);
    CHECK(hd.error == nullptr);
    cipherbird_hidden_data_report_free(nullptr);

    CryptoHealthReport h1{};
    h1.error = owned("e");
    cipherbird_health_report_free(&h1);
    CHECK(h1.error == nullptr);
    cipherbird_health_report_free(nullptr);

    CryptoHealthReport2 h2{};
    h2.summary = owned("s");
    h2.error = owned("e");
    cipherbird_health_report2_free(&h2);
    CHECK(h2.summary == nullptr);
    CHECK(h2.error == nullptr);
    cipherbird_health_report2_free(nullptr);

    CryptoLiveFeedReport lf{};
    lf.reason = owned("r");
    lf.error = owned("e");
    cipherbird_live_feed_report_free(&lf);
    CHECK(lf.reason == nullptr);
    CHECK(lf.error == nullptr);
    cipherbird_live_feed_report_free(nullptr);

    CryptoLiveStatus ls{};
    ls.last_reason = owned("r");
    ls.error = owned("e");
    cipherbird_live_status_free(&ls);
    CHECK(ls.last_reason == nullptr);
    CHECK(ls.error == nullptr);
    cipherbird_live_status_free(nullptr);
}

#ifdef CIPHERBIRD_HAS_STEGO
TEST("c-abi/free/file-inspection-from-the-engine") {
    REQUIRE(cipherbird_init() == 0);
    const uint8_t junk[] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    auto fi = cipherbird_stego_inspect_bytes(junk, sizeof junk, CIPHERBIRD_MEDIA_PNG);
    CHECK(fi.parses == 0);
    cipherbird_file_inspection_free(&fi);
    CHECK(fi.detail == nullptr);
    CHECK(fi.error == nullptr);
}
#endif

void run_tests_c_abi_surface() {
    RUN("c-abi/version/matches-header");
    RUN("c-abi/features/report-the-build");
    RUN("c-abi/free/buffer-result-success-and-error");
    RUN("c-abi/free/structs-with-strings-reset-and-accept-null");
#ifdef CIPHERBIRD_HAS_STEGO
    RUN("c-abi/free/file-inspection-from-the-engine");
#endif
}
