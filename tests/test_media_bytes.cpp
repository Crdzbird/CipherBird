/* The media functions on bytes held in memory: media entropy, the suite's
 * file-as-key, and the composed physical, image-factor and HPKE stego seals.
 * Each agrees with its file twin: the same bytes as a file give the same
 * keys, and what one seals the other opens. */
#include "test_framework.hpp"
#include "../bridge/cipherbird_c.h"

#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

using namespace test;

namespace {

using crypto::stego::MediaFormat;
using MG = crypto::stego::MediaGenerator;

std::string tmp(const std::string& name) {
    return (std::filesystem::temp_directory_path() / ("cb_media_bytes_" + name)).string();
}

std::vector<uint8_t> slurp(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    return { std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>() };
}

void spit(const std::string& path, const std::vector<uint8_t>& bytes) {
    std::ofstream f(path, std::ios::binary);
    f.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}

std::vector<uint8_t> noise_ppm(uint32_t seed) {
    std::string header = "P6\n64 64\n255\n";
    std::vector<uint8_t> out(header.begin(), header.end());
    uint32_t s = seed ? seed : 1;
    for (int i = 0; i < 64 * 64 * 3; ++i) {
        s ^= s << 13; s ^= s >> 17; s ^= s << 5;
        out.push_back(static_cast<uint8_t>(s));
    }
    return out;
}

std::vector<uint8_t> cover_ppm() {
    const auto path = tmp("cover.ppm");
    (void)MG::generate_ppm(path, 256, 256);
    auto bytes = slurp(path);
    std::filesystem::remove(path);
    return bytes;
}

std::vector<uint8_t> take(CryptoBufferResult r) {
    std::vector<uint8_t> out;
    if (r.buf.data) out.assign(r.buf.data, r.buf.data + r.buf.len);
    cipherbird_buffer_free(&r.buf);
    if (r.error) cipherbird_str_free(r.error);
    return out;
}

std::string error_of(CryptoBufferResult r) {
    std::string e = r.error ? r.error : "";
    if (r.error) cipherbird_str_free(r.error);
    cipherbird_buffer_free(&r.buf);
    return e;
}

std::vector<uint8_t> raw_of(CryptoEntropyHandle h) {
    auto raw = take(cipherbird_entropy_raw(h));
    cipherbird_entropy_free(h);
    return raw;
}

uint8_t wire(MediaFormat f) { return static_cast<uint8_t>(f); }

std::span<const uint8_t> sp(const std::vector<uint8_t>& v) { return { v.data(), v.size() }; }

const std::vector<uint8_t> kPlain = { 'm', 'e', 'e', 't', ' ', 'a', 't', ' ', '4', 0x00, 0xff };
const std::vector<uint8_t> kAad = { 'h', 'd', 'r' };

}

/// Deterministic entropy, the health report and the key and seal helpers on
/// bytes agree with the same bytes read from a file.
TEST("media-bytes/entropy-agrees-with-files") {
    REQUIRE(cipherbird_init() == 0);
    const auto media = noise_ppm(0xC0FFEE);
    const auto path = tmp("key.ppm");
    spit(path, media);

    char* err = nullptr;
    auto from_bytes = raw_of(cipherbird_entropy_from_bytes(media.data(), media.size(), 1, 0.0, 0, &err));
    REQUIRE(err == nullptr);
    auto from_file = raw_of(cipherbird_entropy_from_file_with_policy(path.c_str(), 1, 0.0, 0, &err));
    REQUIRE(err == nullptr);
    CHECK(from_bytes.size() == 64);
    CHECK(from_bytes == from_file);

    auto live = raw_of(cipherbird_entropy_from_bytes(media.data(), media.size(), 0, 0.0, 0, &err));
    REQUIRE(err == nullptr);
    CHECK(live.size() == 64 && live != from_bytes);

    auto hb = cipherbird_entropy_assess_health_bytes(media.data(), media.size(), 0, 1.0);
    auto hf = cipherbird_entropy_assess_file_health_v2(path.c_str(), 0, 1.0);
    REQUIRE(hb.error == nullptr && hf.error == nullptr);
    CHECK(hb.sample_bytes == hf.sample_bytes && hb.rct_cutoff == hf.rct_cutoff);
    CHECK(hb.min_entropy_per_byte == hf.min_entropy_per_byte);
    CHECK(std::string(hb.summary) == std::string(hf.summary));
    cipherbird_str_free(hb.summary);
    cipherbird_str_free(hf.summary);

    CHECK(take(cipherbird_key_from_bytes(media.data(), media.size())).size() == 32);

    CryptoPacket pkt = cipherbird_seal_with_bytes(media.data(), media.size(), "the photo is the key", "ctx", &err);
    REQUIRE(err == nullptr);
    auto opened = take(cipherbird_open_from_file(path.c_str(), &pkt, "ctx"));
    CHECK(std::string(opened.begin(), opened.end()) == "the photo is the key");
    auto again = take(cipherbird_open_with_bytes(media.data(), media.size(), &pkt, "ctx"));
    CHECK(again == opened);
    const auto other = noise_ppm(0xBADF00D);
    CHECK(!error_of(cipherbird_open_with_bytes(other.data(), other.size(), &pkt, "ctx")).empty());
    cipherbird_packet_free(&pkt);

    std::filesystem::remove(path);
}

/// The suite's file-as-key opens across bytes and files in both directions,
/// and other key media fails closed.
TEST("media-bytes/suite-agrees-with-files") {
    REQUIRE(cipherbird_init() == 0);
#if defined(CIPHERBIRD_HAS_OPENSSL) && defined(CIPHERBIRD_HAS_PQ) && defined(CIPHERBIRD_HAS_NATIVE_COMBINERS)
    const auto media = noise_ppm(0x5EED);
    const auto path = tmp("suite.ppm");
    spit(path, media);

    auto env = take(cipherbird_suite_seal_with_media(kPlain.data(), kPlain.size(), media.data(), media.size(),
                                                     kAad.data(), kAad.size()));
    REQUIRE(!env.empty());
    CHECK(take(cipherbird_suite_open_with_file(env.data(), env.size(), path.c_str(), kAad.data(), kAad.size())) == kPlain);

    auto env_file = take(cipherbird_suite_seal_with_file(kPlain.data(), kPlain.size(), path.c_str(),
                                                         kAad.data(), kAad.size()));
    REQUIRE(!env_file.empty());
    CHECK(take(cipherbird_suite_open_with_media(env_file.data(), env_file.size(), media.data(), media.size(),
                                                kAad.data(), kAad.size())) == kPlain);

    const auto other = noise_ppm(0x0DD);
    CHECK(!error_of(cipherbird_suite_open_with_media(env.data(), env.size(), other.data(), other.size(),
                                                     kAad.data(), kAad.size())).empty());
    std::filesystem::remove(path);
#else
    const auto media = noise_ppm(0x5EED);
    CHECK(!error_of(cipherbird_suite_seal_with_media(kPlain.data(), kPlain.size(), media.data(), media.size(),
                                                     kAad.data(), kAad.size())).empty());
#endif
}

/// PhysicalSeal on bytes: a carrier sealed in memory opens from files, a
/// carrier sealed through files opens in memory, other key media fails.
TEST("media-bytes/physical-seal") {
    REQUIRE(cipherbird_init() == 0);
    const auto key = noise_ppm(0xC0FFEE);
    const auto cover = cover_ppm();
    const auto key_path = tmp("pkey.ppm");
    const auto cover_path = tmp("pcover.ppm");
    const auto stego_path = tmp("pstego.ppm");
    spit(key_path, key);
    spit(cover_path, cover);
    const uint8_t ppm = wire(MediaFormat::PPM_IMAGE);

    auto carrier = take(cipherbird_physical_seal_bytes(key.data(), key.size(), kPlain.data(), kPlain.size(),
                                                       kAad.data(), kAad.size(), cover.data(), cover.size(), ppm));
    REQUIRE(carrier.size() == cover.size());
    spit(stego_path, carrier);
    auto opened = crypto::PhysicalSeal::open(key_path, sp(kAad), stego_path);
    REQUIRE(opened.is_ok());
    CHECK(opened.value() == kPlain);

    REQUIRE(crypto::PhysicalSeal::seal(key_path, sp(kPlain), sp(kAad), cover_path, stego_path).is_ok());
    const auto from_file = slurp(stego_path);
    CHECK(take(cipherbird_physical_open_bytes(key.data(), key.size(), kAad.data(), kAad.size(),
                                              from_file.data(), from_file.size(), ppm)) == kPlain);

    const auto other = noise_ppm(0xBEEF);
    CHECK(!error_of(cipherbird_physical_open_bytes(other.data(), other.size(), kAad.data(), kAad.size(),
                                                   carrier.data(), carrier.size(), ppm)).empty());
    CHECK(error_of(cipherbird_physical_seal_bytes(key.data(), key.size(), kPlain.data(), kPlain.size(),
                                                  nullptr, 0, cover.data(), cover.size(), 0x42))
          == "stego: unknown media format");

    std::filesystem::remove(key_path);
    std::filesystem::remove(cover_path);
    std::filesystem::remove(stego_path);
}

/// ImageFactorSeal on bytes agrees with its file twin in both directions.
TEST("media-bytes/image-factor") {
    REQUIRE(cipherbird_init() == 0);
    const std::vector<uint8_t> seed(32, 0x5a);
    const auto image = noise_ppm(0xFEEDBEEF);
    const auto cover = cover_ppm();
    const auto image_path = tmp("ref.ppm");
    const auto cover_path = tmp("icover.ppm");
    const auto stego_path = tmp("istego.ppm");
    spit(image_path, image);
    spit(cover_path, cover);
    const uint8_t ppm = wire(MediaFormat::PPM_IMAGE);

    auto input_bytes = crypto::ImageFactorSeal::image_input_bytes(sp(image));
    auto input_file = crypto::ImageFactorSeal::image_input(image_path);
    REQUIRE(input_bytes.is_ok() && input_file.is_ok());
    CHECK(input_bytes.value().span().size() == input_file.value().span().size());
    CHECK(std::equal(input_bytes.value().span().begin(), input_bytes.value().span().end(),
                     input_file.value().span().begin()));

    auto carrier = take(cipherbird_image_factor_seal_bytes(seed.data(), seed.size(), image.data(), image.size(),
                                                           kPlain.data(), kPlain.size(), nullptr, 0,
                                                           cover.data(), cover.size(), ppm));
    REQUIRE(!carrier.empty());
    spit(stego_path, carrier);
    auto opened = crypto::ImageFactorSeal::open(sp(seed), image_path, {}, stego_path);
    REQUIRE(opened.is_ok());
    CHECK(opened.value() == kPlain);

    REQUIRE(crypto::ImageFactorSeal::seal(sp(seed), image_path, sp(kPlain), sp(kAad), cover_path, stego_path).is_ok());
    const auto from_file = slurp(stego_path);
    CHECK(take(cipherbird_image_factor_open_bytes(seed.data(), seed.size(), image.data(), image.size(),
                                                  kAad.data(), kAad.size(), from_file.data(), from_file.size(),
                                                  ppm)) == kPlain);

    const auto other = noise_ppm(0x1234);
    CHECK(!error_of(cipherbird_image_factor_open_bytes(seed.data(), seed.size(), other.data(), other.size(),
                                                       kAad.data(), kAad.size(), from_file.data(), from_file.size(),
                                                       ppm)).empty());

    std::filesystem::remove(image_path);
    std::filesystem::remove(cover_path);
    std::filesystem::remove(stego_path);
}

/// HpkeStegoSeal on bytes returns the encapsulation with the carrier, opens
/// across bytes and files, and clears out_enc on failure.
TEST("media-bytes/hpke-stego") {
    REQUIRE(cipherbird_init() == 0);
    auto recip = crypto::Hpke::generate_keypair();
    const std::vector<uint8_t> info = { 's', 'e', 's', 's', 'i', 'o', 'n' };
    const auto cover = cover_ppm();
    const auto stego_path = tmp("hstego.ppm");
    const uint8_t ppm = wire(MediaFormat::PPM_IMAGE);
    const auto pk = recip.public_key.span();
    const auto sk = recip.secret_key.span();

    CryptoBuffer enc{ nullptr, 0 };
    auto carrier = take(cipherbird_hpke_stego_seal_bytes(pk.data(), pk.size(), kPlain.data(), kPlain.size(),
                                                         kAad.data(), kAad.size(), info.data(), info.size(),
                                                         cover.data(), cover.size(), ppm, &enc));
    REQUIRE(!carrier.empty() && enc.data != nullptr && enc.len > 0);
    spit(stego_path, carrier);
    auto opened = crypto::HpkeStegoSeal::open(sk, { enc.data, enc.len }, sp(kAad), sp(info), stego_path);
    REQUIRE(opened.is_ok());
    CHECK(opened.value() == kPlain);
    CHECK(take(cipherbird_hpke_stego_open_bytes(sk.data(), sk.size(), enc.data, enc.len, kAad.data(), kAad.size(),
                                                info.data(), info.size(), carrier.data(), carrier.size(),
                                                ppm)) == kPlain);
    CHECK(!error_of(cipherbird_hpke_stego_open_bytes(sk.data(), sk.size(), enc.data, enc.len, nullptr, 0,
                                                     info.data(), info.size(), carrier.data(), carrier.size(),
                                                     ppm)).empty());
    cipherbird_buffer_free(&enc);

    CryptoBuffer failed{ reinterpret_cast<uint8_t*>(0x1), 7 };
    CHECK(error_of(cipherbird_hpke_stego_seal_bytes(pk.data(), pk.size(), kPlain.data(), kPlain.size(), nullptr, 0,
                                                    nullptr, 0, cover.data(), cover.size(), 0x42, &failed))
          == "stego: unknown media format");
    CHECK(failed.data == nullptr && failed.len == 0);
    CHECK(!error_of(cipherbird_hpke_stego_seal_bytes(pk.data(), pk.size(), kPlain.data(), kPlain.size(), nullptr, 0,
                                                     nullptr, 0, cover.data(), cover.size(), ppm, nullptr)).empty());

    std::filesystem::remove(stego_path);
}

/// NULL with a length, empty media and an unknown format fail with an error
/// instead of crashing.
TEST("media-bytes/bad-input") {
    REQUIRE(cipherbird_init() == 0);
    char* err = nullptr;
    CHECK(cipherbird_entropy_from_bytes(nullptr, 10, 1, 0.0, 0, &err) == nullptr);
    CHECK(err != nullptr);
    cipherbird_str_free(err);
    err = nullptr;
    CHECK(cipherbird_entropy_from_bytes(nullptr, 0, 1, 0.0, 0, &err) == nullptr);
    CHECK(err != nullptr);
    cipherbird_str_free(err);

    auto h = cipherbird_entropy_assess_health_bytes(nullptr, 10, 0, 1.0);
    CHECK(h.error != nullptr && h.summary == nullptr);
    cipherbird_str_free(h.error);

    CHECK(!error_of(cipherbird_key_from_bytes(nullptr, 0)).empty());
    CHECK(!error_of(cipherbird_physical_open_bytes(nullptr, 5, nullptr, 0, nullptr, 0,
                                                   wire(MediaFormat::PPM_IMAGE))).empty());
    CHECK(!error_of(cipherbird_image_factor_open_bytes(nullptr, 0, nullptr, 0, nullptr, 0, nullptr, 0,
                                                       wire(MediaFormat::UNKNOWN))).empty());
}

void run_tests_media_bytes() {
    RUN("media-bytes/entropy-agrees-with-files");
    RUN("media-bytes/suite-agrees-with-files");
    RUN("media-bytes/physical-seal");
    RUN("media-bytes/image-factor");
    RUN("media-bytes/hpke-stego");
    RUN("media-bytes/bad-input");
}
