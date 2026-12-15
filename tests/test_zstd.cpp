/// cipherbird_zstd_decompress: the known answers of tests/vectors/zstd
/// (frames from the reference zstd tool, crafted refusals and the zstd chunks
/// of ojo's cipherpack golden files), the argument checks, the exact output
/// bound of a frame that declares no content size, and the Swift slice
/// tests' copy of the vectors.
#include "test_framework.hpp"
#include "json_lite.hpp"
#include "../bridge/cipherbird_c.h"
#include <sodium.h>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
using namespace test;

namespace {

std::vector<uint8_t> from_hex(const std::string& h) {
    std::vector<uint8_t> out(h.size() / 2);
    for (size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<uint8_t>(std::stoul(h.substr(2 * i, 2), nullptr, 16));
    }
    return out;
}

std::string sha256_hex(const uint8_t* p, size_t n) {
    uint8_t digest[crypto_hash_sha256_BYTES];
    crypto_hash_sha256(digest, p, n);
    std::string s(64, '0');
    static const char* const kHex = "0123456789abcdef";
    for (size_t i = 0; i < sizeof digest; ++i) {
        s[2 * i] = kHex[digest[i] >> 4];
        s[2 * i + 1] = kHex[digest[i] & 15];
    }
    return s;
}

size_t num(const Json& t, const char* k) {
    const Json* v = t.get(k);
    return v ? static_cast<size_t>(std::stoull(v->s)) : 0;
}

std::string read_file(const char* rel) {
    std::ifstream f(std::string(CIPHERBIRD_SOURCE_DIR) + rel, std::ios::binary);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

Json load_vectors() {
    const std::string text = read_file("/tests/vectors/zstd/vectors.json");
    JsonParser p{text};
    Json doc = p.value();
    if (!p.ok) doc = Json{};
    return doc;
}

CryptoStatus status_of(const std::string& result) {
    if (result == "ok") return CIPHERBIRD_OK;
    if (result == "argument") return CIPHERBIRD_E_ARGUMENT;
    if (result == "malformed" || result == "no_content_size" || result == "trailing_data" ||
        result == "frame_count") {
        return CIPHERBIRD_E_FORMAT;
    }
    if (result == "too_large") return CIPHERBIRD_E_LIMIT;
    if (result == "dictionary") return CIPHERBIRD_E_UNAVAILABLE;
    if (result == "internal") return CIPHERBIRD_E_NOMEM;
    return -1;
}

CryptoStatus decompress(const std::vector<uint8_t>& src, size_t max, uint32_t flags, CryptoBuffer* out) {
    return cipherbird_zstd_decompress(src.empty() ? nullptr : src.data(), src.size(), max, flags, out);
}

}

TEST("zstd/known-answers") {
    REQUIRE(cipherbird_init() == CIPHERBIRD_OK);
    const Json doc = load_vectors();
    const Json* vectors = doc.get("vectors");
    const Json* codes = doc.get("codes");
    REQUIRE(vectors != nullptr && codes != nullptr);
    REQUIRE(vectors->arr.size() >= 40);
    size_t ok = 0;
    size_t refused = 0;
    for (const Json& v : vectors->arr) {
        const std::string name = jstr(v, "name");
        const std::string result = jstr(v, "result");
        REQUIRE(codes->get(result) != nullptr);
        const CryptoStatus want = status_of(result);
        REQUIRE(want >= 0);
        const auto src = from_hex(jstr(v, "frame"));
        CryptoBuffer out{reinterpret_cast<uint8_t*>(1), 1};
        const CryptoStatus rc = decompress(src, num(v, "max_output"), static_cast<uint32_t>(num(v, "flags")), &out);
        if (rc != want) std::fprintf(stderr, "    %s: got %s, want %s: %s\n", name.c_str(), cipherbird_status_name(rc),
                                    cipherbird_status_name(want), cipherbird_last_error());
        CHECK(rc == want);
        if (rc == CIPHERBIRD_OK) {
            CHECK(out.data != nullptr);
            CHECK(out.len == num(v, "output_len"));
            CHECK(sha256_hex(out.data, out.len) == jstr(v, "output_sha256"));
            ++ok;
        } else {
            CHECK(out.data == nullptr && out.len == 0);
            ++refused;
        }
        cipherbird_buffer_free(&out);
    }
    CHECK(ok >= 15);
    CHECK(refused >= 20);
}

TEST("zstd/arguments") {
    REQUIRE(cipherbird_init() == CIPHERBIRD_OK);
    const uint8_t empty_frame[] = {0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x00, 0x01, 0x00, 0x00};
    CryptoBuffer out{nullptr, 0};
    CHECK(cipherbird_zstd_decompress(empty_frame, sizeof empty_frame, 0, 0, nullptr)
          == CIPHERBIRD_E_ARGUMENT);
    CHECK(cipherbird_zstd_decompress(nullptr, 9, 0, 0, &out) == CIPHERBIRD_E_ARGUMENT);
    CHECK(cipherbird_zstd_decompress(empty_frame, sizeof empty_frame, 0, 4, &out)
          == CIPHERBIRD_E_ARGUMENT);
    CHECK(cipherbird_zstd_decompress(empty_frame, sizeof empty_frame, 0, 0x80000000u, &out)
          == CIPHERBIRD_E_ARGUMENT);
    CHECK(cipherbird_zstd_decompress(nullptr, 0, 16, 0, &out) == CIPHERBIRD_E_FORMAT);
    CHECK(out.data == nullptr && out.len == 0);
    CHECK(cipherbird_zstd_decompress(empty_frame, sizeof empty_frame, 0,
                                     CIPHERBIRD_ZSTD_ONE_FRAME | CIPHERBIRD_ZSTD_REQUIRE_CONTENT_SIZE,
                                     &out) == CIPHERBIRD_OK);
    CHECK(out.data != nullptr && out.len == 0);
    cipherbird_buffer_free(&out);
}

TEST("zstd/unsized-frame-bound-is-exact") {
    REQUIRE(cipherbird_init() == CIPHERBIRD_OK);
    const Json doc = load_vectors();
    const Json* vectors = doc.get("vectors");
    REQUIRE(vectors != nullptr);
    std::vector<uint8_t> bomb;
    for (const Json& v : vectors->arr) {
        if (jstr(v, "name") == "bomb_unsized_64_mib") bomb = from_hex(jstr(v, "frame"));
    }
    REQUIRE(!bomb.empty());
    const size_t full = size_t{64} << 20;
    CryptoBuffer out{nullptr, 0};
    CHECK(decompress(bomb, full - 1, CIPHERBIRD_ZSTD_ONE_FRAME, &out) == CIPHERBIRD_E_LIMIT);
    CHECK(out.data == nullptr);
    CHECK(decompress(bomb, full, CIPHERBIRD_ZSTD_ONE_FRAME, &out) == CIPHERBIRD_OK);
    REQUIRE(out.len == full);
    bool zeros = true;
    for (size_t i = 0; i < out.len; ++i) zeros = zeros && out.data[i] == 0;
    CHECK(zeros);
    cipherbird_buffer_free(&out);
    CHECK(decompress(bomb, full, CIPHERBIRD_ZSTD_ONE_FRAME | CIPHERBIRD_ZSTD_REQUIRE_CONTENT_SIZE, &out)
          == CIPHERBIRD_E_FORMAT);
}

TEST("zstd/small-unsized-frame-under-a-huge-bound") {
    REQUIRE(cipherbird_init() == CIPHERBIRD_OK);
    const uint8_t hello[] = {0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x00, 0x29, 0x00, 0x00,
                             'h', 'e', 'l', 'l', 'o'};
    CryptoBuffer out{nullptr, 0};
    REQUIRE(cipherbird_zstd_decompress(hello, sizeof hello, SIZE_MAX, CIPHERBIRD_ZSTD_ONE_FRAME, &out)
            == CIPHERBIRD_OK);
    CHECK(out.len == 5 && std::memcmp(out.data, "hello", 5) == 0);
    cipherbird_buffer_free(&out);
    CHECK(cipherbird_zstd_decompress(hello, sizeof hello, 4, 0, &out) == CIPHERBIRD_E_LIMIT);
    CHECK(out.data == nullptr);
    REQUIRE(cipherbird_zstd_decompress(hello, sizeof hello, 5, 0, &out) == CIPHERBIRD_OK);
    CHECK(out.len == 5);
    cipherbird_buffer_free(&out);
}

TEST("zstd/declared-size-refused-before-decoding") {
    REQUIRE(cipherbird_init() == CIPHERBIRD_OK);
    const uint8_t huge[] = {0x28, 0xb5, 0x2f, 0xfd, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
                            0x01, 0x00, 0x00};
    CryptoBuffer out{nullptr, 0};
    CHECK(cipherbird_zstd_decompress(huge, sizeof huge, size_t{1} << 30, 0, &out)
          == CIPHERBIRD_E_LIMIT);
    CHECK(cipherbird_zstd_decompress(huge, sizeof huge, size_t{1} << 30, CIPHERBIRD_ZSTD_ONE_FRAME, &out)
          == CIPHERBIRD_E_LIMIT);
    CHECK(out.data == nullptr && out.len == 0);
}

TEST("zstd/swift-fixture-is-the-same-file") {
    const std::string here = read_file("/tests/vectors/zstd/vectors.json");
    const std::string swift = read_file(
        "/bridge/bindings/swift/SliceTests/Tests/CipherBirdSliceTests/Fixtures/zstd_vectors.json");
    CHECK(!here.empty());
    CHECK(here == swift);
}

void run_tests_zstd() {
    RUN("zstd/known-answers");
    RUN("zstd/arguments");
    RUN("zstd/unsized-frame-bound-is-exact");
    RUN("zstd/small-unsized-frame-under-a-huge-bound");
    RUN("zstd/declared-size-refused-before-decoding");
    RUN("zstd/swift-fixture-is-the-same-file");
}
