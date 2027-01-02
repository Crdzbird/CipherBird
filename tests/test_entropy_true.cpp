/**
 * TrueRandom: bytes backed by measured physical noise. The processor's own
 * jitter is exercised for real, and stand-in sources prove that a stuck, a
 * patterned, a dying and a too-short source are each handled as documented.
 */
#include "test_framework.hpp"
#include "../bridge/cipherbird_c.h"
using namespace test;
#include <sodium.h>
#include <cmath>
#include <cstring>
#include <memory>
#include <set>
#include <string>
#include <vector>

#if defined(__unix__) || defined(__APPLE__)
#include <sys/wait.h>
#include <unistd.h>
#endif

using crypto::entropy::CpuRng;
using crypto::entropy::JitterSource;
using crypto::entropy::NoiseSource;
using crypto::entropy::ToeplitzExtractor;
using crypto::entropy::TrueRandom;
using crypto::entropy::TrueRandomPolicy;
using crypto::entropy::assess_health;
using crypto::entropy::lag_prediction_bits_per_byte;

namespace {

/// Samples drawn from the system generator, good for `healthy` samples and a
/// constant after that. A `healthy` of zero never runs out.
class ScriptedSource final : public NoiseSource {
public:
    explicit ScriptedSource(std::uint64_t healthy = 0) : healthy_(healthy) {}
    std::uint64_t sample() noexcept override {
        ++taken_;
        if (healthy_ != 0 && taken_ > healthy_) return 77;
        std::uint64_t v;
        randombytes_buf(&v, sizeof v);
        return v;
    }
    const char* name() const noexcept override { return "scripted"; }

private:
    std::uint64_t healthy_;
    std::uint64_t taken_ = 0;
};

/// The same value every time: a counter that stopped.
class StuckSource final : public NoiseSource {
public:
    std::uint64_t sample() noexcept override { return 100; }
    const char* name() const noexcept override { return "stuck"; }
};

/// A fixed duration read on a coarse clock: 16 or 17 ticks, decided only by
/// where the tick boundary falls. It varies and carries no entropy.
class QuantisedSource final : public NoiseSource {
public:
    std::uint64_t sample() noexcept override {
        const double before = std::floor(static_cast<double>(n_) * 16.37);
        ++n_;
        return static_cast<std::uint64_t>(std::floor(static_cast<double>(n_) * 16.37) - before);
    }
    const char* name() const noexcept override { return "quantised"; }

private:
    std::uint64_t n_ = 0;
};

/// One bit of noise per sample until it has been lengthened twice.
class ShortSource final : public NoiseSource {
public:
    std::uint64_t sample() noexcept override {
        std::uint64_t v;
        randombytes_buf(&v, sizeof v);
        return level_ < 2 ? (v & 1) : v;
    }
    const char* name() const noexcept override { return "short"; }
    bool lengthen() noexcept override {
        if (level_ >= 4) return false;
        ++level_;
        return true;
    }
    std::size_t work() const noexcept override { return level_; }

private:
    std::size_t level_ = 0;
};

/// Full noise while it is being assessed at start-up, then one bit per
/// sample until it is lengthened: a machine that got quieter.
class FadingSource final : public NoiseSource {
public:
    std::uint64_t sample() noexcept override {
        std::uint64_t v;
        randombytes_buf(&v, sizeof v);
        ++taken_;
        return (taken_ <= TrueRandom::CALIBRATION_SAMPLES || level_ > 0) ? v : (v & 1);
    }
    const char* name() const noexcept override { return "fading"; }
    bool lengthen() noexcept override {
        ++level_;
        return true;
    }
    std::size_t work() const noexcept override { return level_; }

private:
    std::uint64_t taken_ = 0;
    std::size_t   level_ = 0;
};

/// One of six values per sample, about two and a half bits, and no way to
/// make a sample longer: a machine with little noise.
class ModestSource final : public NoiseSource {
public:
    std::uint64_t sample() noexcept override {
        static constexpr std::uint8_t kValues[6] = { 0x1B, 0x6C, 0xA5, 0xD2, 0x39, 0xC7 };
        return kValues[randombytes_uniform(6)];
    }
    const char* name() const noexcept override { return "modest"; }
};

/// A fresh lead value opens every window of 512 samples and fills close to
/// half of it at random places, with random bytes between: plenty of
/// entropy overall, and more of one value in a window than the standard
/// policy's adaptive-proportion cutoff allows.
class LumpySource final : public NoiseSource {
public:
    std::uint64_t sample() noexcept override {
        const bool opens = n_++ % 512 == 0;
        if (opens) lead_ = static_cast<std::uint8_t>(lead_ + 37);
        if (opens || randombytes_uniform(100) < 45) return lead_;
        std::uint8_t v = lead_;
        while (v == lead_) v = static_cast<std::uint8_t>(randombytes_uniform(256));
        return v;
    }
    const char* name() const noexcept override { return "lumpy"; }

private:
    std::uint64_t n_ = 0;
    std::uint8_t  lead_ = 0;
};

/// A hundred random values played over and over: every value as common as
/// the next, and nothing new after the first pass.
class ReplaySource final : public NoiseSource {
public:
    ReplaySource() { randombytes_buf(tape_, sizeof tape_); }
    std::uint64_t sample() noexcept override { return tape_[n_++ % sizeof tape_]; }
    const char* name() const noexcept override { return "replay"; }

private:
    std::uint8_t  tape_[100];
    std::uint64_t n_ = 0;
};

std::vector<std::uint8_t> ramp(std::size_t n) {
    std::vector<std::uint8_t> v(n);
    for (std::size_t i = 0; i < n; ++i) v[i] = static_cast<std::uint8_t>(i * 7 + 3);
    return v;
}

std::string hex(const std::array<std::uint8_t, 32>& a) {
    return crypto::hex_encode(std::vector<std::uint8_t>(a.begin(), a.end()));
}

bool mentions(const std::string& text, const char* what) {
    return text.find(what) != std::string::npos;
}

}

TEST("true_random/jitter-samples-vary") {
    if (!JitterSource::supported()) return;
    JitterSource j;
    REQUIRE(j.ready());
    CHECK_EQ(j.work(), JitterSource::MIN_ACCESSES);
    std::set<std::uint64_t> counts;
    REQUIRE(j.begin());
    for (int i = 0; i < 4096; ++i) counts.insert(j.sample() & 0xffffffffu);
    j.end();
    CHECK(counts.size() >= 64);
    CHECK(counts.count(0) == 0);
    CHECK(j.lengthen());
    CHECK_EQ(j.work(), 2 * JitterSource::MIN_ACCESSES);
    CHECK(std::string(j.name()) == "cpu-jitter");
}

TEST("true_random/generates-from-the-processor") {
    auto made = TrueRandom::create();
    if (!JitterSource::supported()) {
        CHECK_ERR(made);
        return;
    }
    REQUIRE(made.is_ok());
    auto& t = made.value();
    auto a = t.generate(32);
    auto b = t.generate(32);
    REQUIRE(a.is_ok());
    REQUIRE(b.is_ok());
    CHECK_EQ(a.value().size(), std::size_t{32});
    CHECK(std::memcmp(a.value().data(), b.value().data(), 32) != 0);
    auto odd = t.generate(70);
    REQUIRE(odd.is_ok());
    CHECK_EQ(odd.value().size(), std::size_t{70});

    const auto s = t.status();
    CHECK(s.source == "cpu-jitter");
    CHECK(s.work >= JitterSource::MIN_ACCESSES);
    CHECK_EQ(s.bytes_generated, std::uint64_t{134});
    CHECK(s.chunks_accepted >= 5);
    CHECK(s.credited_bits_total >= 5 * TrueRandom::BLOCK_CREDIT_BITS);
    CHECK(s.samples >= TrueRandom::CALIBRATION_SAMPLES + 5 * TrueRandom::CHUNK_SAMPLES);
    CHECK(s.last_health.min_entropy_per_byte >= t.policy().min_bits_per_sample);
    CHECK(s.last_reason.empty());
    CHECK(s.last_lag_bits >= t.policy().min_bits_per_sample);
    CHECK_EQ(s.chunk_samples, TrueRandom::CHUNK_SAMPLES);
    CHECK_EQ(s.cpu_rng.empty(), !CpuRng::available());
}

TEST("true_random/output-looks-uniform") {
    if (!JitterSource::supported()) return;
    auto made = TrueRandom::create();
    REQUIRE(made.is_ok());
    auto out = made.value().generate(1024);
    REQUIRE(out.is_ok());
    const auto h = assess_health({ out.value().data(), out.value().size() }, 4.0);
    CHECK(h.min_entropy_per_byte >= 4.5);
    CHECK(h.rct_passed);
    CHECK(h.apt_passed);
}

TEST("true_random/two-generators-never-agree") {
    auto one = TrueRandom::with_source(std::make_unique<ScriptedSource>());
    auto two = TrueRandom::with_source(std::make_unique<ScriptedSource>());
    REQUIRE(one.is_ok());
    REQUIRE(two.is_ok());
    auto a = one.value().generate(64);
    auto b = two.value().generate(64);
    REQUIRE(a.is_ok());
    REQUIRE(b.is_ok());
    CHECK(std::memcmp(a.value().data(), b.value().data(), 64) != 0);
    CHECK(one.value().status().source == "scripted");
}

TEST("true_random/a-stuck-source-is-refused") {
    auto made = TrueRandom::with_source(std::make_unique<StuckSource>());
    REQUIRE(made.is_err());
    CHECK(mentions(made.error().message, "\"stuck\" is not usable"));
    CHECK(mentions(made.error().message, "0.00 bits of min-entropy per sample"));
}

TEST("true_random/clock-quantisation-alone-is-refused") {
    auto made = TrueRandom::with_source(std::make_unique<QuantisedSource>());
    REQUIRE(made.is_err());
    CHECK(mentions(made.error().message, "\"quantised\" is not usable"));
}

TEST("true_random/a-source-that-dies-fails-closed") {
    const std::uint64_t alive = TrueRandom::CALIBRATION_SAMPLES + 3 * TrueRandom::CHUNK_SAMPLES;
    auto made = TrueRandom::with_source(std::make_unique<ScriptedSource>(alive));
    REQUIRE(made.is_ok());
    auto& t = made.value();
    CHECK_OK(t.generate(96));
    auto dead = t.generate(32);
    REQUIRE(dead.is_err());
    CHECK(mentions(dead.error().message, "failed its health tests 8 times in a row"));
    CHECK(mentions(dead.error().message, "nothing was generated"));
    const auto s = t.status();
    CHECK_EQ(s.chunks_accepted, std::uint64_t{3});
    CHECK_EQ(s.chunks_rejected, std::uint64_t{8});
    CHECK_EQ(s.bytes_generated, std::uint64_t{96});
    CHECK(!s.last_reason.empty());
    CHECK_ERR(t.generate(32));
}

TEST("true_random/a-short-source-is-lengthened") {
    auto made = TrueRandom::with_source(std::make_unique<ShortSource>());
    REQUIRE(made.is_ok());
    CHECK_EQ(made.value().status().work, std::size_t{2});
    CHECK_OK(made.value().generate(32));
}

TEST("true_random/a-source-that-fades-is-lengthened-again") {
    auto made = TrueRandom::with_source(std::make_unique<FadingSource>());
    REQUIRE(made.is_ok());
    CHECK_EQ(made.value().status().work, std::size_t{0});
    CHECK_OK(made.value().generate(64));
    const auto s = made.value().status();
    CHECK_EQ(s.work, std::size_t{1});
    CHECK_EQ(s.chunks_rejected, std::uint64_t{1});
    CHECK_EQ(s.chunks_accepted, std::uint64_t{2});
}

TEST("true_random/a-machine-with-little-noise-gets-the-patient-policy") {
    auto made = TrueRandom::with_source(std::make_unique<ModestSource>());
    REQUIRE(made.is_ok());
    auto& t = made.value();
    CHECK_EQ(t.policy().min_bits_per_sample, 1.0);
    CHECK_EQ(t.policy().credited_bits_per_sample, 0.125);
    CHECK_EQ(t.status().chunk_samples, std::size_t{4096});
    CHECK_EQ(t.status().last_health.apt_cutoff, crypto::entropy::apt_cutoff_for(1.0));
    CHECK_EQ(t.status().last_health.rct_cutoff, crypto::entropy::rct_cutoff_for(1.0));
    auto a = t.generate(32);
    auto b = t.generate(32);
    REQUIRE(a.is_ok());
    REQUIRE(b.is_ok());
    CHECK(std::memcmp(a.value().data(), b.value().data(), 32) != 0);
    CHECK(t.status().credited_bits_total >= 2 * TrueRandom::BLOCK_CREDIT_BITS);

    auto strict = TrueRandom::with_source(std::make_unique<ModestSource>(),
                                          TrueRandomPolicy::standard());
    REQUIRE(strict.is_err());
    CHECK(mentions(strict.error().message, "where 3.00 are required"));
    CHECK_OK(TrueRandom::with_source(std::make_unique<ModestSource>(), TrueRandomPolicy::patient()));
}

TEST("true_random/the-patient-policy-is-judged-by-its-own-cutoffs") {
    auto strict = TrueRandom::with_source(std::make_unique<LumpySource>(),
                                          TrueRandomPolicy::standard());
    REQUIRE(strict.is_err());
    CHECK(mentions(strict.error().message, "\"lumpy\" is not usable, it "));

    auto made = TrueRandom::with_source(std::make_unique<LumpySource>());
    if (made.is_err()) std::printf("     %s\n", made.error().message.c_str());
    REQUIRE(made.is_ok());
    auto& t = made.value();
    CHECK_EQ(t.policy().min_bits_per_sample, 1.0);
    const auto health = t.status().last_health;
    CHECK(health.max_window_count >= crypto::entropy::apt_cutoff_for(2.0));
    CHECK(health.max_window_count < crypto::entropy::apt_cutoff_for(1.0));
    CHECK_OK(t.generate(32));
}

TEST("true_random/a-lower-credit-makes-chunks-longer") {
    TrueRandomPolicy p;
    p.credited_bits_per_sample = 0.05;
    auto made = TrueRandom::with_source(std::make_unique<ScriptedSource>(), p);
    REQUIRE(made.is_ok());
    CHECK_OK(made.value().generate(64));
    const auto s = made.value().status();
    CHECK_EQ(s.chunk_samples, std::size_t{10240});
    CHECK_EQ(s.chunks_accepted, std::uint64_t{2});
    CHECK_EQ(s.samples, std::uint64_t{TrueRandom::CALIBRATION_SAMPLES + 2 * 10240});
    CHECK(s.credited_bits_total >= 2 * TrueRandom::BLOCK_CREDIT_BITS);
    CHECK_EQ(TrueRandom::with_source(std::make_unique<ScriptedSource>()).value().status().chunk_samples,
             TrueRandom::CHUNK_SAMPLES);
}

TEST("true_random/a-replayed-tape-is-refused") {
    auto made = TrueRandom::with_source(std::make_unique<ReplaySource>());
    REQUIRE(made.is_err());
    CHECK(mentions(made.error().message, "\"replay\" is not usable"));
    CHECK(mentions(made.error().message, "lag prediction 0."));
}

TEST("lag_prediction/sees-a-period-the-other-estimates-miss") {
    std::vector<std::uint8_t> tape(100), played(4096), fresh(4096);
    randombytes_buf(tape.data(), tape.size());
    for (std::size_t i = 0; i < played.size(); ++i) played[i] = tape[i % tape.size()];
    randombytes_buf(fresh.data(), fresh.size());
    const auto h = assess_health({ played.data(), played.size() }, 2.0);
    CHECK(h.min_entropy_per_byte > 4.0);
    CHECK(lag_prediction_bits_per_byte({ played.data(), played.size() }) < 0.1);
    CHECK(lag_prediction_bits_per_byte({ fresh.data(), fresh.size() }) > 6.0);
    CHECK(lag_prediction_bits_per_byte(std::vector<std::uint8_t>(4096, 9)) < 0.01);
    CHECK_EQ(lag_prediction_bits_per_byte({}), 0.0);
}

TEST("toeplitz/matches-the-reference-vectors") {
    const auto small = ramp(64);
    const auto chunk = ramp(2048);
    auto a = ToeplitzExtractor(64).extract({ small.data(), small.size() });
    auto b = ToeplitzExtractor(2048).extract({ chunk.data(), chunk.size() });
    REQUIRE(a.is_ok());
    REQUIRE(b.is_ok());
    CHECK(hex(a.value()) == "5a414411f5a1296ee262ab850376e91afe938348b13265c1824f00d9109dd120");
    CHECK(hex(b.value()) == "0652891d8a72c32612bd98ae460b67dceabace436cd86fe26c83cee0c3a8cd14");
    std::vector<std::uint8_t> one(64, 0);
    one[0] = 1;
    auto c = ToeplitzExtractor(64).extract({ one.data(), one.size() });
    REQUIRE(c.is_ok());
    CHECK(hex(c.value()) == "5a276fe4c5cd9caadb4092639ce29ab2b332507ffe4a2f87e1e5753e2e21098e");
}

TEST("toeplitz/is-linear-and-checks-its-input") {
    const ToeplitzExtractor t(2048);
    std::vector<std::uint8_t> x(2048), y(2048), both(2048);
    randombytes_buf(x.data(), x.size());
    randombytes_buf(y.data(), y.size());
    for (std::size_t i = 0; i < both.size(); ++i) both[i] = x[i] ^ y[i];
    const auto ex = t.extract({ x.data(), x.size() }).value();
    const auto ey = t.extract({ y.data(), y.size() }).value();
    const auto eb = t.extract({ both.data(), both.size() }).value();
    for (std::size_t i = 0; i < ex.size(); ++i) CHECK_EQ(eb[i], static_cast<std::uint8_t>(ex[i] ^ ey[i]));
    const std::vector<std::uint8_t> zeros(2048, 0);
    CHECK(hex(t.extract({ zeros.data(), zeros.size() }).value()) == std::string(64, '0'));
    CHECK_EQ(t.input_bytes(), std::size_t{2048});
    CHECK_ERR(t.extract({ x.data(), 2040 }));
    CHECK_ERR(ToeplitzExtractor(0).extract({}));
}

TEST("toeplitz/extracted-jitter-alone-looks-uniform") {
    if (!JitterSource::supported()) return;
    JitterSource j;
    REQUIRE(j.ready());
    const ToeplitzExtractor t(TrueRandom::CHUNK_SAMPLES);
    std::vector<std::uint8_t> chunk(TrueRandom::CHUNK_SAMPLES), out;
    for (int block = 0; block < 256; ++block) {
        REQUIRE(j.begin());
        for (auto& b : chunk) b = static_cast<std::uint8_t>(j.sample());
        j.end();
        const auto e = t.extract({ chunk.data(), chunk.size() });
        REQUIRE(e.is_ok());
        out.insert(out.end(), e.value().begin(), e.value().end());
    }
    std::size_t ones = 0;
    for (std::uint8_t b : out) ones += static_cast<std::size_t>(__builtin_popcount(b));
    const double share = static_cast<double>(ones) / static_cast<double>(8 * out.size());
    CHECK(share > 0.49 && share < 0.51);
    const auto h = assess_health({ out.data(), out.size() }, 4.0);
    CHECK(h.min_entropy_per_byte >= 6.0);
    CHECK(h.rct_passed);
    CHECK(h.apt_passed);
    CHECK(lag_prediction_bits_per_byte({ out.data(), out.size() }) >= 6.0);
}

TEST("cpu_rng/fills-or-reports-that-it-cannot") {
    std::uint8_t a[61], b[61];
    std::memset(a, 0xAA, sizeof a);
    const bool ok = CpuRng::fill(a, sizeof a);
    CHECK_EQ(ok, CpuRng::available());
    CHECK_EQ(std::string(CpuRng::name()).empty(), !CpuRng::available());
    if (!ok) {
        for (std::uint8_t v : a) CHECK_EQ(v, std::uint8_t{0});
        return;
    }
    REQUIRE(CpuRng::fill(b, sizeof b));
    CHECK(std::memcmp(a, b, sizeof a) != 0);
}

TEST("true_random/policy-and-sizes-are-checked") {
    TrueRandomPolicy weak_floor;
    weak_floor.min_bits_per_sample = 0.5;
    CHECK_ERR(TrueRandom::with_source(std::make_unique<ScriptedSource>(), weak_floor));
    TrueRandomPolicy greedy;
    greedy.credited_bits_per_sample = 1.0;
    CHECK_ERR(TrueRandom::with_source(std::make_unique<ScriptedSource>(), greedy));
    TrueRandomPolicy stingy;
    stingy.credited_bits_per_sample = 0.001;
    CHECK_ERR(TrueRandom::with_source(std::make_unique<ScriptedSource>(), stingy));
    TrueRandomPolicy no_retry;
    no_retry.max_failed_chunks = 0;
    CHECK_ERR(TrueRandom::with_source(std::make_unique<ScriptedSource>(), no_retry));
    CHECK_ERR(TrueRandom::with_source(nullptr));

    auto made = TrueRandom::with_source(std::make_unique<ScriptedSource>());
    REQUIRE(made.is_ok());
    CHECK_ERR(made.value().generate(0));
    CHECK_ERR(made.value().generate(TrueRandom::MAX_BYTES_PER_REQUEST + 1));
    TrueRandom moved = std::move(made.value());
    CHECK_OK(moved.generate(1));
    CHECK_ERR(made.value().generate(1));
}

TEST("true_random/a-forked-child-never-repeats-its-parent") {
#if defined(__unix__) || defined(__APPLE__)
    if (!JitterSource::supported()) return;
    auto made = TrueRandom::create();
    REQUIRE(made.is_ok());
    auto& t = made.value();
    int fds[2];
    REQUIRE(pipe(fds) == 0);
    const pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        close(fds[0]);
        auto theirs = t.generate(32);
        if (theirs.is_err()) _exit(2);
        const ssize_t w = write(fds[1], theirs.value().data(), 32);
        _exit(w == 32 ? 0 : 1);
    }
    close(fds[1]);
    auto mine = t.generate(32);
    std::uint8_t theirs[32] = {};
    std::size_t got = 0;
    while (got < sizeof theirs) {
        const ssize_t r = read(fds[0], theirs + got, sizeof theirs - got);
        if (r <= 0) break;
        got += static_cast<std::size_t>(r);
    }
    close(fds[0]);
    int status = 0;
    waitpid(pid, &status, 0);
    REQUIRE(mine.is_ok());
    REQUIRE(got == sizeof theirs);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(std::memcmp(mine.value().data(), theirs, sizeof theirs) != 0);
#endif
}

TEST("true_random/c-abi-returns-bytes-or-says-why") {
    CHECK_EQ(cipherbird_init(), CIPHERBIRD_OK);
    CHECK_EQ(cipherbird_true_random_available(), JitterSource::supported() ? 1 : 0);
    CryptoBuffer none{ nullptr, 0 };
    CHECK_EQ(cipherbird_true_random_bytes(0, &none), CIPHERBIRD_E_ARGUMENT);
    CHECK_EQ(cipherbird_true_random_bytes(65537, &none), CIPHERBIRD_E_ARGUMENT);
    CHECK_EQ(cipherbird_true_random_bytes(32, nullptr), CIPHERBIRD_E_ARGUMENT);
    CHECK(none.data == nullptr);
    CryptoBuffer a{ nullptr, 0 }, b{ nullptr, 0 };
    if (!JitterSource::supported()) {
        CHECK_EQ(cipherbird_true_random_bytes(32, &a), CIPHERBIRD_E_UNAVAILABLE);
        return;
    }
    REQUIRE(cipherbird_true_random_bytes(32, &a) == CIPHERBIRD_OK);
    REQUIRE(cipherbird_true_random_bytes(48, &b) == CIPHERBIRD_OK);
    CHECK_EQ(a.len, std::size_t{32});
    CHECK_EQ(b.len, std::size_t{48});
    CHECK(std::memcmp(a.data, b.data, 32) != 0);
    cipherbird_buffer_free(&a);
    cipherbird_buffer_free(&b);
    CHECK(a.data == nullptr);
}

void run_tests_entropy_true() {
    RUN("true_random/jitter-samples-vary");
    RUN("true_random/generates-from-the-processor");
    RUN("true_random/output-looks-uniform");
    RUN("true_random/two-generators-never-agree");
    RUN("true_random/a-stuck-source-is-refused");
    RUN("true_random/clock-quantisation-alone-is-refused");
    RUN("true_random/a-source-that-dies-fails-closed");
    RUN("true_random/a-short-source-is-lengthened");
    RUN("true_random/a-source-that-fades-is-lengthened-again");
    RUN("true_random/a-machine-with-little-noise-gets-the-patient-policy");
    RUN("true_random/the-patient-policy-is-judged-by-its-own-cutoffs");
    RUN("true_random/a-lower-credit-makes-chunks-longer");
    RUN("true_random/a-replayed-tape-is-refused");
    RUN("lag_prediction/sees-a-period-the-other-estimates-miss");
    RUN("toeplitz/matches-the-reference-vectors");
    RUN("toeplitz/is-linear-and-checks-its-input");
    RUN("toeplitz/extracted-jitter-alone-looks-uniform");
    RUN("cpu_rng/fills-or-reports-that-it-cannot");
    RUN("true_random/c-abi-returns-bytes-or-says-why");
    RUN("true_random/policy-and-sizes-are-checked");
    RUN("true_random/a-forked-child-never-repeats-its-parent");
}
