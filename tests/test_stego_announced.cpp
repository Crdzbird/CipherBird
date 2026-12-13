/* extract_announced reads an embedded stream only as far as its header
 * announces: the header first, then header and payload, never past the
 * carrier's capacity. Every outcome parses exactly as a full read would,
 * and the formats that use it still round-trip and still reject a cover
 * that carries nothing. */
#include "test_framework.hpp"

#include <filesystem>
#include <string>
#include <utility>
#include <vector>

using namespace test;

namespace {

using crypto::Bytes;
using crypto::stego::MediaFormat;
using crypto::stego::StegoHeader;
using MG = crypto::stego::MediaGenerator;

struct Recorder {
    Bytes stream;
    std::vector<std::size_t> reads;

    Bytes operator()(std::size_t n) {
        reads.push_back(n);
        Bytes out(n, 0);
        for (std::size_t i = 0; i < n && i < stream.size(); ++i) out[i] = stream[i];
        return out;
    }
};

std::span<const uint8_t> sp(const Bytes& b) { return {b.data(), b.size()}; }

const Bytes kKey(32, 0x42);

std::string tmp(const std::string& name) {
    return (std::filesystem::temp_directory_path() / ("cb_announced_" + name)).string();
}

}

TEST("stego_announced/reads-header-then-payload") {
    const Bytes payload(40, 0x17);
    Recorder r{crypto::stego::make_embed_stream(sp(payload), MediaFormat::PNG_IMAGE), {}};
    Bytes raw = crypto::stego::extract_announced(std::ref(r), 100000, {});
    REQUIRE(r.reads.size() == 2);
    CHECK_EQ(r.reads[0], StegoHeader::SIZE);
    CHECK_EQ(r.reads[1], StegoHeader::SIZE + payload.size());
    auto parsed = crypto::stego::parse_embed_stream(sp(raw));
    REQUIRE(parsed.is_ok());
    CHECK(parsed.value() == payload);
}

TEST("stego_announced/keyed-header") {
    const Bytes payload(9, 0x33);
    Recorder r{crypto::stego::make_embed_stream(sp(payload), MediaFormat::BMP_IMAGE, sp(kKey)), {}};
    Bytes raw = crypto::stego::extract_announced(std::ref(r), 5000, sp(kKey));
    REQUIRE(r.reads.size() == 2);
    CHECK_EQ(r.reads[1], StegoHeader::SIZE + payload.size());
    auto parsed = crypto::stego::parse_embed_stream(sp(raw), sp(kKey));
    REQUIRE(parsed.is_ok());
    CHECK(parsed.value() == payload);
}

TEST("stego_announced/nothing-embedded") {
    Recorder r{Bytes(4096, 0xA5), {}};
    Bytes raw = crypto::stego::extract_announced(std::ref(r), 4096, {});
    CHECK_EQ(r.reads.size(), std::size_t{1});
    CHECK_EQ(raw.size(), StegoHeader::SIZE);
    auto mine = crypto::stego::parse_embed_stream(sp(raw));
    auto full = crypto::stego::parse_embed_stream(sp(r.stream));
    REQUIRE(mine.is_err());
    REQUIRE(full.is_err());
    CHECK_EQ(mine.error().message, full.error().message);
}

TEST("stego_announced/announces-more-than-capacity") {
    const Bytes payload(500, 0x01);
    Recorder r{crypto::stego::make_embed_stream(sp(payload), MediaFormat::GIF_IMAGE), {}};
    const std::size_t max = 200;
    Bytes raw = crypto::stego::extract_announced(std::ref(r), max, {});
    REQUIRE(r.reads.size() == 2);
    CHECK_EQ(r.reads[1], max);
    auto mine = crypto::stego::parse_embed_stream(sp(raw));
    REQUIRE(mine.is_err());
    CHECK(mine.error().message.find("got 200 bytes") != std::string::npos);
}

TEST("stego_announced/capacity-below-header") {
    Recorder r{Bytes(64, 0), {}};
    Bytes raw = crypto::stego::extract_announced(std::ref(r), 10, {});
    CHECK_EQ(r.reads.size(), std::size_t{1});
    CHECK_EQ(raw.size(), std::size_t{10});
    CHECK(crypto::stego::parse_embed_stream(sp(raw)).is_err());
}

TEST("stego_announced/formats-round-trip") {
    const Bytes payload(48, 0x6B);
    const std::string ppm = tmp("cover.ppm"), wav = tmp("cover.wav");
    REQUIRE(MG::generate_ppm(ppm, 256, 256).is_ok());
    REQUIRE(MG::generate_wav(wav, 44100, 1, 4.0).is_ok());
    for (const auto& [cover, out] : {std::pair{ppm, tmp("out.ppm")}, std::pair{wav, tmp("out.wav")}}) {
        REQUIRE(crypto::stego::StegoEngine::embed(cover, sp(payload), out).is_ok());
        auto back = crypto::stego::StegoEngine::extract(out);
        REQUIRE(back.is_ok());
        CHECK(back.value() == payload);
        CHECK(crypto::stego::StegoEngine::extract(cover).is_err());
        std::filesystem::remove(out);
    }
    std::filesystem::remove(ppm);
    std::filesystem::remove(wav);
}

void run_tests_stego_announced() {
    RUN("stego_announced/reads-header-then-payload");
    RUN("stego_announced/keyed-header");
    RUN("stego_announced/nothing-embedded");
    RUN("stego_announced/announces-more-than-capacity");
    RUN("stego_announced/capacity-below-header");
    RUN("stego_announced/formats-round-trip");
}
