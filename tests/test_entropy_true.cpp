/**
 * TrueRandom: bytes backed by measured physical noise. The processor's own
 * jitter is exercised for real, and stand-in sources prove that a stuck, a
 * patterned, a dying and a too-short source are each handled as documented.
 */
#include "test_framework.hpp"
using namespace test;
#include <sodium.h>
#include <cmath>
#include <cstring>
#include <memory>
#include <set>
#include <string>

#if defined(__unix__) || defined(__APPLE__)
#include <sys/wait.h>
#include <unistd.h>
#endif

using crypto::entropy::JitterSource;
using crypto::entropy::NoiseSource;
using crypto::entropy::TrueRandom;
using crypto::entropy::TrueRandomPolicy;
using crypto::entropy::assess_health;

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

TEST("true_random/a-lower-credit-harvests-more") {
    TrueRandomPolicy p;
    p.credited_bits_per_sample = 0.05;
    auto made = TrueRandom::with_source(std::make_unique<ScriptedSource>(), p);
    REQUIRE(made.is_ok());
    CHECK_OK(made.value().generate(32));
    CHECK_EQ(made.value().status().chunks_accepted, std::uint64_t{4});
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

void run_tests_entropy_true() {
    RUN("true_random/jitter-samples-vary");
    RUN("true_random/generates-from-the-processor");
    RUN("true_random/output-looks-uniform");
    RUN("true_random/two-generators-never-agree");
    RUN("true_random/a-stuck-source-is-refused");
    RUN("true_random/clock-quantisation-alone-is-refused");
    RUN("true_random/a-source-that-dies-fails-closed");
    RUN("true_random/a-short-source-is-lengthened");
    RUN("true_random/a-lower-credit-harvests-more");
    RUN("true_random/policy-and-sizes-are-checked");
    RUN("true_random/a-forked-child-never-repeats-its-parent");
}
