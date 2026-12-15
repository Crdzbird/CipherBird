/* The media functions on bytes held in memory: media entropy, the suite's
 * file-as-key, and the composed physical, image-factor and HPKE stego seals.
 * Each agrees with its file twin: the same bytes as a file give the same
 * keys, and what one seals the other opens. */
#include "test_framework.hpp"
#include "../bridge/cipherbird_c.h"
#include "c_abi_v4.hpp"

#include <filesystem>
#include <stdexcept>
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

using v4::take_ok;

std::vector<uint8_t> raw_of(CryptoEntropyHandle h) {
    CryptoBuffer b{};
    auto raw = take_ok(cipherbird_entropy_raw(h, &b), b);
    cipherbird_entropy_free(h);
    return raw;
}

CryptoEntropyHandle entropy_of(const std::vector<uint8_t>& media, int deterministic) {
    CryptoEntropyHandle h = nullptr;
    const CryptoStatus st = cipherbird_entropy_from_bytes(media.data(), media.size(), deterministic, 0.0, 0, &h);
    if (st != CIPHERBIRD_OK) throw std::runtime_error(std::string("entropy_from_bytes: ") + cipherbird_last_error());
    return h;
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

    auto from_bytes = raw_of(entropy_of(media, 1));
    CryptoEntropyHandle file_handle = nullptr;
    REQUIRE_STATUS(cipherbird_entropy_from_file_with_policy(path.c_str(), 1, 0.0, 0, &file_handle), CIPHERBIRD_OK);
    auto from_file = raw_of(file_handle);
    CHECK(from_bytes.size() == 64);
    CHECK(from_bytes == from_file);

    auto live = raw_of(entropy_of(media, 0));
    CHECK(live.size() == 64 && live != from_bytes);

    CryptoHealthReport2 hb{};
    CryptoHealthReport2 hf{};
    CHECK_STATUS(cipherbird_entropy_assess_health_bytes(media.data(), media.size(), 0, 1.0, &hb), CIPHERBIRD_OK);
    CHECK_STATUS(cipherbird_entropy_assess_file_health_v2(path.c_str(), 0, 1.0, &hf), CIPHERBIRD_OK);
    REQUIRE(hb.summary != nullptr && hf.summary != nullptr);
    CHECK(hb.sample_bytes == hf.sample_bytes && hb.rct_cutoff == hf.rct_cutoff);
    CHECK(hb.min_entropy_per_byte == hf.min_entropy_per_byte);
    CHECK(std::string(hb.summary) == std::string(hf.summary));
    cipherbird_health_report2_free(&hb);
    cipherbird_health_report2_free(&hf);

    CryptoBuffer key{};
    CHECK(take_ok(cipherbird_key_from_bytes(media.data(), media.size(), &key), key).size() == 32);

    CryptoPacket pkt{};
    REQUIRE_STATUS(cipherbird_seal_with_bytes(media.data(), media.size(), "the photo is the key", "ctx", &pkt),
                   CIPHERBIRD_OK);
    CryptoBuffer ob{};
    auto opened = take_ok(cipherbird_open_from_file(path.c_str(), &pkt, "ctx", &ob), ob);
    CHECK(std::string(opened.begin(), opened.end()) == "the photo is the key");
    auto again = take_ok(cipherbird_open_with_bytes(media.data(), media.size(), &pkt, "ctx", &ob), ob);
    CHECK(again == opened);
    const auto other = noise_ppm(0xBADF00D);
    CHECK_STATUS(cipherbird_open_with_bytes(other.data(), other.size(), &pkt, "ctx", &ob), CIPHERBIRD_E_VERIFY);
    CHECK(v4::zeroed(ob) && v4::has_error());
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

    CryptoBuffer b{};
    auto env = take_ok(cipherbird_suite_seal_with_media(kPlain.data(), kPlain.size(), media.data(), media.size(),
                                                        kAad.data(), kAad.size(), &b), b);
    REQUIRE(!env.empty());
    CHECK(take_ok(cipherbird_suite_open_with_file(env.data(), env.size(), path.c_str(), kAad.data(), kAad.size(), &b),
                  b) == kPlain);

    auto env_file = take_ok(cipherbird_suite_seal_with_file(kPlain.data(), kPlain.size(), path.c_str(),
                                                            kAad.data(), kAad.size(), &b), b);
    REQUIRE(!env_file.empty());
    CHECK(take_ok(cipherbird_suite_open_with_media(env_file.data(), env_file.size(), media.data(), media.size(),
                                                   kAad.data(), kAad.size(), &b), b) == kPlain);

    const auto other = noise_ppm(0x0DD);
    CHECK_STATUS(cipherbird_suite_open_with_media(env.data(), env.size(), other.data(), other.size(),
                                                  kAad.data(), kAad.size(), &b), CIPHERBIRD_E_VERIFY);
    CHECK(v4::zeroed(b) && v4::has_error());
    std::filesystem::remove(path);
#else
    const auto media = noise_ppm(0x5EED);
    v4::Buf b;
    CHECK_STATUS(cipherbird_suite_seal_with_media(kPlain.data(), kPlain.size(), media.data(), media.size(),
                                                  kAad.data(), kAad.size(), b.out()), CIPHERBIRD_E_UNAVAILABLE);
    CHECK(v4::has_error());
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

    CryptoBuffer b{};
    auto carrier = take_ok(cipherbird_physical_seal_bytes(key.data(), key.size(), kPlain.data(), kPlain.size(),
                                                          kAad.data(), kAad.size(), cover.data(), cover.size(), ppm,
                                                          &b), b);
    REQUIRE(carrier.size() == cover.size());
    spit(stego_path, carrier);
    auto opened = crypto::PhysicalSeal::open(key_path, sp(kAad), stego_path);
    REQUIRE(opened.is_ok());
    CHECK(opened.value() == kPlain);

    REQUIRE(crypto::PhysicalSeal::seal(key_path, sp(kPlain), sp(kAad), cover_path, stego_path).is_ok());
    const auto from_file = slurp(stego_path);
    CHECK(take_ok(cipherbird_physical_open_bytes(key.data(), key.size(), kAad.data(), kAad.size(),
                                                 from_file.data(), from_file.size(), ppm, &b), b) == kPlain);

    const auto other = noise_ppm(0xBEEF);
    CHECK_STATUS(cipherbird_physical_open_bytes(other.data(), other.size(), kAad.data(), kAad.size(),
                                                carrier.data(), carrier.size(), ppm, &b), CIPHERBIRD_E_FORMAT);
    CHECK(v4::zeroed(b) && v4::has_error());
    CHECK_STATUS(cipherbird_physical_seal_bytes(key.data(), key.size(), kPlain.data(), kPlain.size(),
                                                nullptr, 0, cover.data(), cover.size(), 0x42, &b),
                 CIPHERBIRD_E_ARGUMENT);
    CHECK(std::string(cipherbird_last_error()) == "stego: unknown media format");
    CHECK(v4::zeroed(b));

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

    CryptoBuffer b{};
    auto carrier = take_ok(cipherbird_image_factor_seal_bytes(seed.data(), seed.size(), image.data(), image.size(),
                                                              kPlain.data(), kPlain.size(), nullptr, 0,
                                                              cover.data(), cover.size(), ppm, &b), b);
    REQUIRE(!carrier.empty());
    spit(stego_path, carrier);
    auto opened = crypto::ImageFactorSeal::open(sp(seed), image_path, {}, stego_path);
    REQUIRE(opened.is_ok());
    CHECK(opened.value() == kPlain);

    REQUIRE(crypto::ImageFactorSeal::seal(sp(seed), image_path, sp(kPlain), sp(kAad), cover_path, stego_path).is_ok());
    const auto from_file = slurp(stego_path);
    CHECK(take_ok(cipherbird_image_factor_open_bytes(seed.data(), seed.size(), image.data(), image.size(),
                                                     kAad.data(), kAad.size(), from_file.data(), from_file.size(),
                                                     ppm, &b), b) == kPlain);

    const auto other = noise_ppm(0x1234);
    CHECK_STATUS(cipherbird_image_factor_open_bytes(seed.data(), seed.size(), other.data(), other.size(),
                                                    kAad.data(), kAad.size(), from_file.data(), from_file.size(),
                                                    ppm, &b), CIPHERBIRD_E_FORMAT);
    CHECK(v4::zeroed(b) && v4::has_error());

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
    CryptoBuffer b{};
    auto carrier = take_ok(cipherbird_hpke_stego_seal_bytes(pk.data(), pk.size(), kPlain.data(), kPlain.size(),
                                                            kAad.data(), kAad.size(), info.data(), info.size(),
                                                            cover.data(), cover.size(), ppm, &enc, &b), b);
    REQUIRE(!carrier.empty() && enc.data != nullptr && enc.len > 0);
    spit(stego_path, carrier);
    auto opened = crypto::HpkeStegoSeal::open(sk, { enc.data, enc.len }, sp(kAad), sp(info), stego_path);
    REQUIRE(opened.is_ok());
    CHECK(opened.value() == kPlain);
    CHECK(take_ok(cipherbird_hpke_stego_open_bytes(sk.data(), sk.size(), enc.data, enc.len, kAad.data(), kAad.size(),
                                                   info.data(), info.size(), carrier.data(), carrier.size(),
                                                   ppm, &b), b) == kPlain);
    CHECK_STATUS(cipherbird_hpke_stego_open_bytes(sk.data(), sk.size(), enc.data, enc.len, nullptr, 0,
                                                  info.data(), info.size(), carrier.data(), carrier.size(),
                                                  ppm, &b), CIPHERBIRD_E_VERIFY);
    CHECK(v4::zeroed(b) && v4::has_error());
    cipherbird_buffer_free(&enc);

    CryptoBuffer failed{ reinterpret_cast<uint8_t*>(0x1), 7 };
    CHECK_STATUS(cipherbird_hpke_stego_seal_bytes(pk.data(), pk.size(), kPlain.data(), kPlain.size(), nullptr, 0,
                                                  nullptr, 0, cover.data(), cover.size(), 0x42, &failed, &b),
                 CIPHERBIRD_E_ARGUMENT);
    CHECK(std::string(cipherbird_last_error()) == "stego: unknown media format");
    CHECK(failed.data == nullptr && failed.len == 0);
    CHECK(v4::zeroed(b));
    CHECK_STATUS(cipherbird_hpke_stego_seal_bytes(pk.data(), pk.size(), kPlain.data(), kPlain.size(), nullptr, 0,
                                                  nullptr, 0, cover.data(), cover.size(), ppm, nullptr, &b),
                 CIPHERBIRD_E_ARGUMENT);
    CHECK(v4::zeroed(b) && v4::has_error());

    std::filesystem::remove(stego_path);
}

/// NULL with a length, empty media and an unknown format fail with an error
/// instead of crashing.
TEST("media-bytes/bad-input") {
    REQUIRE(cipherbird_init() == 0);
    CryptoEntropyHandle h = reinterpret_cast<CryptoEntropyHandle>(0x1);
    CHECK_STATUS(cipherbird_entropy_from_bytes(nullptr, 10, 1, 0.0, 0, &h), CIPHERBIRD_E_ARGUMENT);
    CHECK(h == nullptr && v4::has_error());
    h = reinterpret_cast<CryptoEntropyHandle>(0x1);
    CHECK_STATUS(cipherbird_entropy_from_bytes(nullptr, 0, 1, 0.0, 0, &h), CIPHERBIRD_E_FORMAT);
    CHECK(h == nullptr && v4::has_error());

    CryptoHealthReport2 report{};
    CHECK_STATUS(cipherbird_entropy_assess_health_bytes(nullptr, 10, 0, 1.0, &report), CIPHERBIRD_E_ARGUMENT);
    CHECK(report.summary == nullptr && v4::has_error());
    cipherbird_health_report2_free(&report);

    CryptoBuffer b{};
    CHECK_STATUS(cipherbird_key_from_bytes(nullptr, 0, &b), CIPHERBIRD_E_FORMAT);
    CHECK(v4::zeroed(b) && v4::has_error());
    CHECK_STATUS(cipherbird_physical_open_bytes(nullptr, 5, nullptr, 0, nullptr, 0,
                                                wire(MediaFormat::PPM_IMAGE), &b), CIPHERBIRD_E_ARGUMENT);
    CHECK(v4::zeroed(b) && v4::has_error());
    CHECK_STATUS(cipherbird_image_factor_open_bytes(nullptr, 0, nullptr, 0, nullptr, 0, nullptr, 0,
                                                    wire(MediaFormat::UNKNOWN), &b), CIPHERBIRD_E_ARGUMENT);
    CHECK(v4::zeroed(b) && v4::has_error());
}

void run_tests_media_bytes() {
    RUN("media-bytes/entropy-agrees-with-files");
    RUN("media-bytes/suite-agrees-with-files");
    RUN("media-bytes/physical-seal");
    RUN("media-bytes/image-factor");
    RUN("media-bytes/hpke-stego");
    RUN("media-bytes/bad-input");
}
