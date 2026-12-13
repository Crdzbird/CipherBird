#include "test_framework.hpp"
#include "../bridge/cipherbird_c.h"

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
        const auto from_bytes = take(cipherbird_stego_embed_bytes(
            cover.data(), cover.size(), wire(c.format), kPayload.data(), kPayload.size()));
        CHECK(!from_bytes.empty());
        CHECK(from_bytes == from_file);

        CHECK(take(cipherbird_stego_extract_bytes(from_bytes.data(), from_bytes.size(), wire(c.format)))
              == kPayload);

        CHECK(cipherbird_stego_capacity_bytes(cover.data(), cover.size(), wire(c.format))
              == cipherbird_stego_capacity(cover_path.c_str()));

        auto by_file = cipherbird_stego_inspect(cover_path.c_str());
        auto by_bytes = cipherbird_stego_inspect_bytes(cover.data(), cover.size(), wire(c.format));
        CHECK(by_bytes.error == nullptr);
        CHECK(by_bytes.parses == by_file.parses);
        CHECK(by_bytes.format == by_file.format);
        CHECK(by_bytes.ext_matches == by_file.ext_matches);
        CHECK(by_bytes.width == by_file.width);
        CHECK(by_bytes.height == by_file.height);
        CHECK(by_bytes.file_size == by_file.file_size);
        cipherbird_str_free(by_file.detail);
        cipherbird_str_free(by_bytes.detail);

        CHECK(take(cipherbird_stego_content_digest_bytes(cover.data(), cover.size()))
              == take(cipherbird_stego_content_digest(cover_path.c_str())));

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

    const auto carrier = take(cipherbird_stego_embed_keyed_bytes(
        cover.data(), cover.size(), f, kPayload.data(), kPayload.size(), key.data(), key.size()));
    REQUIRE(!carrier.empty());
    CHECK(take(cipherbird_stego_extract_keyed_bytes(carrier.data(), carrier.size(), f, key.data(), key.size()))
          == kPayload);
    CHECK(!error_of(cipherbird_stego_extract_keyed_bytes(
        carrier.data(), carrier.size(), f, wrong.data(), wrong.size())).empty());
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

    const auto carrier = take(cipherbird_stego_embed_encrypted_bytes(
        cover.data(), cover.size(), f, kPayload.data(), kPayload.size(), key.data(), key.size()));
    REQUIRE(!carrier.empty());
    CHECK(take(cipherbird_stego_extract_decrypt_bytes(carrier.data(), carrier.size(), f, key.data(), key.size()))
          == kPayload);
    CHECK(!error_of(cipherbird_stego_extract_decrypt_bytes(
        carrier.data(), carrier.size(), f, wrong.data(), wrong.size())).empty());

    auto r = cipherbird_stego_embed_encrypted(cover_path.c_str(), kPayload.data(), kPayload.size(),
                                              out_path.c_str(), key.data(), key.size());
    REQUIRE(r.ok == 1);
    const auto written = slurp(out_path);
    CHECK(take(cipherbird_stego_extract_decrypt_bytes(written.data(), written.size(), f, key.data(), key.size()))
          == kPayload);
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
    const auto carrier = take(cipherbird_stego_embed_bytes(
        cover.data(), cover.size(), f, kPayload.data(), kPayload.size()));
    REQUIRE(!carrier.empty());

    auto found = cipherbird_stego_detect_hidden_bytes(carrier.data(), carrier.size(), f);
    CHECK(found.error == nullptr);
    CHECK(found.cipherbird_payload == 1);
    cipherbird_str_free(found.note);
    auto clean = cipherbird_stego_detect_hidden_bytes(cover.data(), cover.size(), f);
    CHECK(clean.error == nullptr);
    CHECK(clean.cipherbird_payload == 0);
    cipherbird_str_free(clean.note);
    std::filesystem::remove(cover_path);
}

/// Unknown formats, NULL pointers, empty and malformed input fail cleanly.
TEST("stego-bytes/bad-input") {
    REQUIRE(cipherbird_init() == 0);
    const std::vector<uint8_t> junk = { 1, 2, 3, 4, 5, 6, 7, 8 };
    const uint8_t png = wire(MediaFormat::PNG_IMAGE);

    CHECK(error_of(cipherbird_stego_extract_bytes(junk.data(), junk.size(), 11)) == "stego: unknown media format");
    CHECK(error_of(cipherbird_stego_embed_bytes(junk.data(), junk.size(), 0xFF, junk.data(), junk.size()))
          == "stego: unknown media format");
    CHECK(cipherbird_stego_capacity_bytes(junk.data(), junk.size(), 11) == 0);
    CHECK(error_of(cipherbird_stego_extract_bytes(nullptr, 4, png)).find("NULL pointer") != std::string::npos);
    CHECK(!error_of(cipherbird_stego_extract_bytes(nullptr, 0, png)).empty());
    CHECK(!error_of(cipherbird_stego_embed_bytes(junk.data(), junk.size(), png, junk.data(), junk.size())).empty());
    CHECK(cipherbird_stego_capacity_bytes(junk.data(), junk.size(), png) == 0);

    auto ins = cipherbird_stego_inspect_bytes(nullptr, 3, png);
    CHECK(ins.error != nullptr);
    cipherbird_str_free(ins.error);
    auto unknown = cipherbird_stego_inspect_bytes(junk.data(), junk.size(), 200);
    CHECK(unknown.error != nullptr);
    cipherbird_str_free(unknown.error);
    auto hid = cipherbird_stego_detect_hidden_bytes(junk.data(), junk.size(), 99);
    CHECK(hid.error != nullptr);
    cipherbird_str_free(hid.error);

    for (uint8_t f = 0; f <= wire(MediaFormat::MP4_VIDEO); ++f) {
        CHECK(!error_of(cipherbird_stego_extract_bytes(junk.data(), junk.size(), f)).empty());
        auto i = cipherbird_stego_inspect_bytes(junk.data(), junk.size(), f);
        cipherbird_str_free(i.detail);
        cipherbird_str_free(i.error);
    }
}

void run_tests_stego_bytes() {
    RUN("stego-bytes/agree-with-files");
    RUN("stego-bytes/keyed");
    RUN("stego-bytes/encrypted");
    RUN("stego-bytes/detect-hidden");
    RUN("stego-bytes/bad-input");
}
