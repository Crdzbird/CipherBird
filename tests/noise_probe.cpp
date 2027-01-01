/**
 * A standalone run of TrueRandom for machines the test suite does not reach.
 * It needs libsodium and nothing else, so one compiler call builds it:
 *
 *   c++ -std=c++20 -O2 -pthread -Iinclude tests/noise_probe.cpp \
 *       $(pkg-config --cflags --libs libsodium) -o noise_probe
 *
 * Exit status 0 means the processor's noise passed, the extractor matched its
 * reference vector and, with CIPHERBIRD_EXPECT_CPU_RNG=1 in the environment,
 * the processor's hardware generator was found and answered.
 */
#include <cipherbird/entropy_true.hpp>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

using namespace crypto::entropy;

namespace {

int failures = 0;

void expect(bool ok, const char* what) {
    std::printf("%s %s\n", ok ? "ok  " : "FAIL", what);
    if (!ok) ++failures;
}

void probe_cpu_rng() {
    const char* wanted = std::getenv("CIPHERBIRD_EXPECT_CPU_RNG");
    const bool expected = wanted != nullptr && std::strcmp(wanted, "1") == 0;
    std::printf("cpu rng: %s\n", CpuRng::available() ? CpuRng::name() : "none");
    if (expected) expect(CpuRng::available(), "the processor reports a hardware generator");
    if (!CpuRng::available()) return;
    std::uint8_t a[64], b[64];
    const bool filled = CpuRng::fill(a, sizeof a) && CpuRng::fill(b, sizeof b);
    expect(filled, "the hardware generator fills two buffers");
    expect(filled && std::memcmp(a, b, sizeof a) != 0, "the two buffers differ");
}

void probe_extractor() {
    std::vector<std::uint8_t> ramp(2048);
    for (std::size_t i = 0; i < ramp.size(); ++i) ramp[i] = static_cast<std::uint8_t>(i * 7 + 3);
    const auto e = ToeplitzExtractor(ramp.size()).extract({ ramp.data(), ramp.size() });
    const std::string want = "0652891d8a72c32612bd98ae460b67dceabace436cd86fe26c83cee0c3a8cd14";
    expect(e.is_ok() && crypto::hex_encode({ e.value().data(), e.value().size() }) == want,
           "the extractor matches its reference vector");
}

void probe_generator() {
    auto made = TrueRandom::create();
    expect(made.is_ok(), "the processor's noise passes the startup assessment");
    if (made.is_err()) {
        std::printf("     %s\n", made.error().message.c_str());
        return;
    }
    auto& t = made.value();
    auto a = t.generate(32);
    auto b = t.generate(32);
    auto many = t.generate(2048);
    expect(a.is_ok() && b.is_ok() && many.is_ok(), "generate returns 32, 32 and 2048 bytes");
    if (a.is_err() || b.is_err() || many.is_err()) return;
    expect(std::memcmp(a.value().data(), b.value().data(), 32) != 0, "two blocks differ");
    const auto s = t.status();
    std::printf("     source %s, %zu accesses per sample, %llu chunks accepted, %llu rejected\n",
                s.source.c_str(), s.work, static_cast<unsigned long long>(s.chunks_accepted),
                static_cast<unsigned long long>(s.chunks_rejected));
    std::printf("     last chunk: most-common-value %.2f, markov %.2f, lag prediction %.2f bits "
                "per sample\n",
                s.last_health.mcv_bits_per_byte, s.last_health.markov_bits_per_byte,
                s.last_lag_bits);
    expect(s.chunks_rejected * 4 <= s.chunks_accepted, "at most one chunk in five was rejected");
}

}

int main() {
    if (sodium_init() < 0) return 2;
    probe_cpu_rng();
    probe_extractor();
    probe_generator();
    std::printf("%s\n", failures == 0 ? "noise probe passed" : "noise probe FAILED");
    return failures == 0 ? 0 : 1;
}
