#include "test_framework.hpp"
#include "../bridge/cipherbird_c.h"
#include "c_abi_v4.hpp"

#include <filesystem>
#include <fstream>
#include <functional>
#include <string>
#include <vector>

using namespace test;

namespace {

using SE = crypto::stego::StegoEngine;
using SA = crypto::stego::StegoAnalyzer;
using MG = crypto::stego::MediaGenerator;
using crypto::stego::MediaFormat;

struct Carrier {
    std::string ext;
    MediaFormat format;
    std::function<crypto::Result<void>(const std::string&)> make;
};

std::vector<Carrier> carriers() {
    return {
        { "ppm",  MediaFormat::PPM_IMAGE,  [](const std::string& p) { return MG::generate_ppm(p, 128, 96); } },
        { "bmp",  MediaFormat::BMP_IMAGE,  [](const std::string& p) { return MG::generate_bmp(p, 128, 96); } },
        { "png",  MediaFormat::PNG_IMAGE,  [](const std::string& p) { return MG::generate_png(p, 128, 96); } },
        { "gif",  MediaFormat::GIF_IMAGE,  [](const std::string& p) { return MG::generate_gif(p, 128, 96); } },
        { "wav",  MediaFormat::WAV_AUDIO,  [](const std::string& p) { return MG::generate_wav(p, 44100, 1, 3.0); } },
        { "crvf", MediaFormat::CRVF_VIDEO, [](const std::string& p) { return MG::generate_crvf(p, 64, 48, 10, 8); } },
        { "avi",  MediaFormat::AVI_VIDEO,  [](const std::string& p) { return MG::generate_avi(p, 64, 48, 10, 8); } },
        { "mp3",  MediaFormat::MP3_AUDIO,  [](const std::string& p) { return MG::generate_mp3(p, 3.0); } },
        { "mp4",  MediaFormat::MP4_VIDEO,  [](const std::string& p) { return MG::generate_mp4(p, 64, 48); } },
    };
}

std::string tmp(const std::string& name) {
    return (std::filesystem::temp_directory_path() / ("cb_stego_bytes_" + name)).string();
}

std::vector<uint8_t> slurp(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    return { std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>() };
}

using v4::take_ok;

uint8_t wire(MediaFormat f) { return static_cast<uint8_t>(f); }

const std::vector<uint8_t> kPayload = { 'b', 'y', 't', 'e', 's', ' ', 'o', 'n', 'l', 'y', 0x00, 0xff };

}

/// For every carrier the byte functions agree with the file functions: the
/// same carrier bytes, payload, capacity, inspection and digest.
TEST("stego-bytes/agree-with-files") {
    REQUIRE(cipherbird_init() == 0);
    for (const auto& c : carriers()) {
        const std::string cover_path = tmp("cover." + c.ext);
        const std::string out_path = tmp("out." + c.ext);
        REQUIRE(c.make(cover_path).is_ok());
        const auto cover = slurp(cover_path);
        REQUIRE(!cover.empty());

        REQUIRE(SE::embed(cover_path, kPayload, out_path).is_ok());
        const auto from_file = slurp(out_path);
        CryptoBuffer b{};
        const auto from_bytes = take_ok(cipherbird_stego_embed_bytes(
            cover.data(), cover.size(), wire(c.format), kPayload.data(), kPayload.size(), &b), b);
        CHECK(!from_bytes.empty());
        CHECK(from_bytes == from_file);

        CHECK(take_ok(cipherbird_stego_extract_bytes(from_bytes.data(), from_bytes.size(), wire(c.format), &b), b)
              == kPayload);

        size_t cap_bytes = 1;
        size_t cap_file = 2;
        CHECK_STATUS(cipherbird_stego_capacity_bytes(cover.data(), cover.size(), wire(c.format), &cap_bytes),
                     CIPHERBIRD_OK);
        CHECK_STATUS(cipherbird_stego_capacity(cover_path.c_str(), &cap_file), CIPHERBIRD_OK);
        CHECK(cap_bytes == cap_file);

        CryptoFileInspection by_file{};
        CryptoFileInspection by_bytes{};
        CHECK_STATUS(cipherbird_stego_inspect(cover_path.c_str(), &by_file), CIPHERBIRD_OK);
        CHECK_STATUS(cipherbird_stego_inspect_bytes(cover.data(), cover.size(), wire(c.format), &by_bytes),
                     CIPHERBIRD_OK);
        CHECK(by_bytes.parses == by_file.parses);
        CHECK(by_bytes.format == by_file.format);
        CHECK(by_bytes.ext_matches == by_file.ext_matches);
        CHECK(by_bytes.width == by_file.width);
        CHECK(by_bytes.height == by_file.height);
        CHECK(by_bytes.file_size == by_file.file_size);
        cipherbird_file_inspection_free(&by_file);
        cipherbird_file_inspection_free(&by_bytes);

        CryptoBuffer d{};
        CHECK(take_ok(cipherbird_stego_content_digest_bytes(cover.data(), cover.size(), &b), b)
              == take_ok(cipherbird_stego_content_digest(cover_path.c_str(), &d), d));

        std::filesystem::remove(cover_path);
        std::filesystem::remove(out_path);
    }
}

/// A keyed carrier made from bytes opens only under the same key.
TEST("stego-bytes/keyed") {
    REQUIRE(cipherbird_init() == 0);
    const std::string cover_path = tmp("keyed.png");
    REQUIRE(MG::generate_png(cover_path, 128, 96).is_ok());
    const auto cover = slurp(cover_path);
    const std::vector<uint8_t> key(32, 0x5a);
    const std::vector<uint8_t> wrong(32, 0xa5);
    const auto f = wire(MediaFormat::PNG_IMAGE);

    CryptoBuffer b{};
    const auto carrier = take_ok(cipherbird_stego_embed_keyed_bytes(
        cover.data(), cover.size(), f, kPayload.data(), kPayload.size(), key.data(), key.size(), &b), b);
    REQUIRE(!carrier.empty());
    CHECK(take_ok(cipherbird_stego_extract_keyed_bytes(carrier.data(), carrier.size(), f, key.data(), key.size(),
                                                       &b), b) == kPayload);
    CHECK_STATUS(cipherbird_stego_extract_keyed_bytes(
        carrier.data(), carrier.size(), f, wrong.data(), wrong.size(), &b), CIPHERBIRD_E_FORMAT);
    CHECK(v4::zeroed(b) && v4::has_error());
    std::filesystem::remove(cover_path);
}

/// The always-encrypt pair round-trips on bytes, refuses a wrong key, and
/// opens a carrier written by the file function.
TEST("stego-bytes/encrypted") {
    REQUIRE(cipherbird_init() == 0);
    const std::string cover_path = tmp("enc.ppm");
    const std::string out_path = tmp("enc_out.ppm");
    REQUIRE(MG::generate_ppm(cover_path, 128, 96).is_ok());
    const auto cover = slurp(cover_path);
    const std::vector<uint8_t> key(32, 0x11);
    const std::vector<uint8_t> wrong(32, 0x22);
    const auto f = wire(MediaFormat::PPM_IMAGE);

    CryptoBuffer b{};
    const auto carrier = take_ok(cipherbird_stego_embed_encrypted_bytes(
        cover.data(), cover.size(), f, kPayload.data(), kPayload.size(), key.data(), key.size(), &b), b);
    REQUIRE(!carrier.empty());
    CHECK(take_ok(cipherbird_stego_extract_decrypt_bytes(carrier.data(), carrier.size(), f, key.data(), key.size(),
                                                         &b), b) == kPayload);
    CHECK_STATUS(cipherbird_stego_extract_decrypt_bytes(
        carrier.data(), carrier.size(), f, wrong.data(), wrong.size(), &b), CIPHERBIRD_E_FORMAT);
    CHECK(v4::zeroed(b) && v4::has_error());

    REQUIRE_STATUS(cipherbird_stego_embed_encrypted(cover_path.c_str(), kPayload.data(), kPayload.size(),
                                                    out_path.c_str(), key.data(), key.size()), CIPHERBIRD_OK);
    const auto written = slurp(out_path);
    CHECK(take_ok(cipherbird_stego_extract_decrypt_bytes(written.data(), written.size(), f, key.data(), key.size(),
                                                         &b), b) == kPayload);
    std::filesystem::remove(cover_path);
    std::filesystem::remove(out_path);
}

/// The hidden-data probe finds an unkeyed payload in a carrier made from
/// bytes and none in the clean cover.
TEST("stego-bytes/detect-hidden") {
    REQUIRE(cipherbird_init() == 0);
    const std::string cover_path = tmp("probe.bmp");
    REQUIRE(MG::generate_bmp(cover_path, 128, 96).is_ok());
    const auto cover = slurp(cover_path);
    const auto f = wire(MediaFormat::BMP_IMAGE);
    CryptoBuffer b{};
    const auto carrier = take_ok(cipherbird_stego_embed_bytes(
        cover.data(), cover.size(), f, kPayload.data(), kPayload.size(), &b), b);
    REQUIRE(!carrier.empty());

    CryptoHiddenDataReport found{};
    CHECK_STATUS(cipherbird_stego_detect_hidden_bytes(carrier.data(), carrier.size(), f, &found), CIPHERBIRD_OK);
    CHECK(found.cipherbird_payload == 1);
    cipherbird_hidden_data_report_free(&found);
    CryptoHiddenDataReport clean{};
    CHECK_STATUS(cipherbird_stego_detect_hidden_bytes(cover.data(), cover.size(), f, &clean), CIPHERBIRD_OK);
    CHECK(clean.cipherbird_payload == 0);
    cipherbird_hidden_data_report_free(&clean);
    std::filesystem::remove(cover_path);
}

/// Unknown formats, NULL pointers, empty and malformed input fail cleanly.
TEST("stego-bytes/bad-input") {
    REQUIRE(cipherbird_init() == 0);
    const std::vector<uint8_t> junk = { 1, 2, 3, 4, 5, 6, 7, 8 };
    const uint8_t png = wire(MediaFormat::PNG_IMAGE);

    const std::string unknown_format = "stego: unknown media format";
    CryptoBuffer b{};
    CHECK_STATUS(cipherbird_stego_extract_bytes(junk.data(), junk.size(), 11, &b), CIPHERBIRD_E_ARGUMENT);
    CHECK(std::string(cipherbird_last_error()) == unknown_format && v4::zeroed(b));
    CHECK_STATUS(cipherbird_stego_embed_bytes(junk.data(), junk.size(), 0xFF, junk.data(), junk.size(), &b),
                 CIPHERBIRD_E_ARGUMENT);
    CHECK(std::string(cipherbird_last_error()) == unknown_format && v4::zeroed(b));
    size_t cap = 1;
    CHECK_STATUS(cipherbird_stego_capacity_bytes(junk.data(), junk.size(), 11, &cap), CIPHERBIRD_E_ARGUMENT);
    CHECK(cap == 0);
    CHECK_STATUS(cipherbird_stego_extract_bytes(nullptr, 4, png, &b), CIPHERBIRD_E_ARGUMENT);
    CHECK(std::string(cipherbird_last_error()).find("NULL pointer") != std::string::npos);
    CHECK_STATUS(cipherbird_stego_extract_bytes(nullptr, 0, png, &b), CIPHERBIRD_E_IO);
    CHECK(v4::zeroed(b) && v4::has_error());
    CHECK_STATUS(cipherbird_stego_embed_bytes(junk.data(), junk.size(), png, junk.data(), junk.size(), &b),
                 CIPHERBIRD_E_FORMAT);
    CHECK(v4::zeroed(b) && v4::has_error());
    cap = 1;
    CHECK_STATUS(cipherbird_stego_capacity_bytes(junk.data(), junk.size(), png, &cap), CIPHERBIRD_E_FORMAT);
    CHECK(cap == 0);

    CryptoFileInspection ins{};
    CHECK_STATUS(cipherbird_stego_inspect_bytes(nullptr, 3, png, &ins), CIPHERBIRD_E_ARGUMENT);
    CHECK(ins.detail == nullptr && v4::has_error());
    CHECK_STATUS(cipherbird_stego_inspect_bytes(junk.data(), junk.size(), 200, &ins), CIPHERBIRD_E_ARGUMENT);
    CHECK(ins.detail == nullptr && v4::has_error());
    CryptoHiddenDataReport hid{};
    CHECK_STATUS(cipherbird_stego_detect_hidden_bytes(junk.data(), junk.size(), 99, &hid), CIPHERBIRD_E_ARGUMENT);
    CHECK(hid.note == nullptr && v4::has_error());

    for (uint8_t f = 0; f <= wire(MediaFormat::MP4_VIDEO); ++f) {
        CHECK(cipherbird_stego_extract_bytes(junk.data(), junk.size(), f, &b) != CIPHERBIRD_OK);
        CHECK(v4::zeroed(b) && v4::has_error());
        CryptoFileInspection i{};
        if (cipherbird_stego_inspect_bytes(junk.data(), junk.size(), f, &i) != CIPHERBIRD_OK)
            CHECK(i.detail == nullptr && v4::has_error());
        cipherbird_file_inspection_free(&i);
    }
}

void run_tests_stego_bytes() {
    RUN("stego-bytes/agree-with-files");
    RUN("stego-bytes/keyed");
    RUN("stego-bytes/encrypted");
    RUN("stego-bytes/detect-hidden");
    RUN("stego-bytes/bad-input");
}
