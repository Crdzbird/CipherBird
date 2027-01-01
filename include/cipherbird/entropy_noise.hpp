#pragma once
/**
 * crypto::entropy noise sources: raw, unconditioned samples of a physical
 * process, for TrueRandom to test and condition.
 *
 * JitterSource is the one source every native platform has. It walks a block
 * of memory larger than the first-level cache, where each step depends on the
 * byte the step before it read, and reports how far a counter that a second
 * core increments as fast as it can got in the meantime. The two cores are
 * not synchronised at the scale of one count, every read of the counter
 * moves its cache line from one core to the other, and the walk itself is
 * moved by cache and TLB state, interrupts and frequency changes. That
 * variation is the noise.
 *
 * The counter is there because hardware clocks are too coarse to see it.
 * Apple silicon ticks every 41.67 ns; measured against that clock on an M3,
 * a walk on a quiet core took the same number of ticks more than half the
 * time, and most of what did vary was only where a tick boundary fell. The
 * counter resolves about a third of a nanosecond on the same machine. The
 * clock's own reading is kept as well and hashed with the count.
 *
 * A sample is a measurement, not a random number. It is biased and its
 * values cluster. Nothing here may be used as key material directly:
 * TrueRandom measures the samples, credits them far below what it measures,
 * and conditions them.
 *
 * The counting thread lives only between begin() and end(), so it costs a
 * core for the millisecond or so a harvest takes and nothing otherwise. On
 * a single core the two threads take turns, a sample then spans a scheduler
 * time slice, and a harvest takes seconds. Browsers round their timers and
 * add noise of their own on purpose, and a web build may have no second
 * thread, so supported() is false there.
 */
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <new>
#include <thread>

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#include <cpuid.h>
#include <immintrin.h>
#endif

namespace crypto::entropy {

/// The processor's own hardware random generator, where it has one: RDSEED
/// on Intel and AMD, which delivers conditioned output of a thermal-noise
/// circuit inside the chip. It is a physical source the library cannot
/// inspect, so TrueRandom mixes it in and credits it nothing.
class CpuRng {
public:
    /// True when the processor reports the instruction.
    [[nodiscard]] static bool available() noexcept {
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
        unsigned a = 0, b = 0, c = 0, d = 0;
        return __get_cpuid_count(7, 0, &a, &b, &c, &d) != 0 && ((b >> 18) & 1u) != 0;
#else
        return false;
#endif
    }

    /// "rdseed" where available() is true, and empty elsewhere.
    [[nodiscard]] static const char* name() noexcept { return available() ? "rdseed" : ""; }

    /// Fills `out` with `n` bytes. False, with `out` cleared, when there is
    /// no generator, when it ran dry, or when it returned a word that is all
    /// zeros, all ones or the word before it, which broken generators have
    /// been seen to do while reporting success.
    [[nodiscard]] static bool fill(std::uint8_t* out, std::size_t n) noexcept {
        if (!available()) return clear(out, n);
        std::uint64_t previous = 0;
        for (std::size_t off = 0; off < n; off += 8) {
            std::uint64_t word = 0;
            if (!draw(&word) || word == 0 || word == ~std::uint64_t{0} || (off != 0 && word == previous))
                return clear(out, n);
            previous = word;
            for (std::size_t b = 0; b < 8 && off + b < n; ++b)
                out[off + b] = static_cast<std::uint8_t>(word >> (8 * b));
        }
        return true;
    }

private:
    [[nodiscard]] static bool clear(std::uint8_t* out, std::size_t n) noexcept {
        for (std::size_t i = 0; i < n; ++i) out[i] = 0;
        return false;
    }

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
    __attribute__((target("rdseed")))
    [[nodiscard]] static bool draw(std::uint64_t* word) noexcept {
        unsigned long long v = 0;
        for (int tries = 0; tries < 64; ++tries) {
            if (_rdseed64_step(&v) == 1) {
                *word = v;
                return true;
            }
            _mm_pause();
        }
        return false;
    }
#else
    [[nodiscard]] static bool draw(std::uint64_t*) noexcept { return false; }
#endif
};

/// A physical process that can be measured on demand. TrueRandom accepts any
/// implementation, so a hardware generator or a sensor can stand in for the
/// processor's timing.
class NoiseSource {
public:
    virtual ~NoiseSource() = default;

    /// Called before a run of samples. False when the source cannot start.
    [[nodiscard]] virtual bool begin() noexcept { return true; }

    /// One raw measurement. All of it is hashed; its low eight bits are the
    /// part that is assessed.
    [[nodiscard]] virtual std::uint64_t sample() noexcept = 0;

    /// Called after a run of samples, also when begin() returned false.
    virtual void end() noexcept {}

    /// A short fixed name for status reports.
    [[nodiscard]] virtual const char* name() const noexcept = 0;

    /// Makes every later sample cover more of the process, for a source that
    /// measured too little noise. False when the source is at its limit.
    [[nodiscard]] virtual bool lengthen() noexcept { return false; }

    /// How much of the process one sample covers, in the source's own unit.
    [[nodiscard]] virtual std::size_t work() const noexcept { return 0; }
};

/// Processor timing jitter: how far a second core counted during one walk
/// through memory.
class JitterSource final : public NoiseSource {
public:
    static constexpr std::size_t MEMORY_BYTES = std::size_t{1} << 19;
    static constexpr std::size_t MIN_ACCESSES = 256;
    static constexpr std::size_t MAX_ACCESSES = 16384;

    JitterSource()
        : memory_(new (std::nothrow) std::uint8_t[MEMORY_BYTES]()),
          shared_(new (std::nothrow) Shared) {}

    JitterSource(const JitterSource&)            = delete;
    JitterSource& operator=(const JitterSource&) = delete;

    ~JitterSource() override { end(); }

    /// False where the platform has no clock or second thread to trust.
    [[nodiscard]] static constexpr bool supported() noexcept {
#if defined(__EMSCRIPTEN__)
        return false;
#else
        return true;
#endif
    }

    /// False when the memory for the walk could not be allocated.
    [[nodiscard]] bool ready() const noexcept { return memory_ != nullptr && shared_ != nullptr; }

    /// Starts the counting thread and waits until it is counting.
    [[nodiscard]] bool begin() noexcept override {
        if (!ready()) return false;
        if (counter_.joinable()) return true;
        shared_->stop.store(false, std::memory_order_relaxed);
        shared_->count.store(0, std::memory_order_relaxed);
        try {
            counter_ = std::thread(count_until_stopped, shared_.get());
        } catch (...) {
            return false;
        }
        const auto give_up = std::chrono::steady_clock::now() + std::chrono::milliseconds(250);
        while (shared_->count.load(std::memory_order_relaxed) == 0) {
            if (std::chrono::steady_clock::now() > give_up) return false;
            std::this_thread::yield();
        }
        last_count_ = shared_->count.load(std::memory_order_relaxed);
        last_clock_ = clock();
        return true;
    }

    /// The count in the low half, the clock's ticks in the high half. A walk
    /// during which the counter stood still measured nothing, because the
    /// counting thread was not running, and is taken again. A counter that
    /// stays still is reported as it is, and fails the assessment.
    [[nodiscard]] std::uint64_t sample() noexcept override {
        walk();
        std::uint64_t count = shared_->count.load(std::memory_order_relaxed);
        for (std::size_t stalls = 0; count == last_count_ && stalls < MAX_STALLS; ++stalls) {
            std::this_thread::yield();
            walk();
            count = shared_->count.load(std::memory_order_relaxed);
        }
        const std::uint64_t now = clock();
        const std::uint64_t counted = count - last_count_;
        const std::uint64_t ticked = now - last_clock_;
        last_count_ = count;
        last_clock_ = now;
        return (ticked << 32) | (counted & 0xffffffffu);
    }

    void end() noexcept override {
        if (!counter_.joinable()) return;
        shared_->stop.store(true, std::memory_order_relaxed);
        counter_.join();
    }

    [[nodiscard]] const char* name() const noexcept override { return "cpu-jitter"; }

    [[nodiscard]] bool lengthen() noexcept override {
        if (accesses_ >= MAX_ACCESSES) return false;
        accesses_ *= 2;
        return true;
    }

    /// Memory accesses per sample.
    [[nodiscard]] std::size_t work() const noexcept override { return accesses_; }

private:
    static constexpr std::size_t STRIDE     = 4099;
    static constexpr std::size_t MAX_STALLS = 1024;

    /// On lines of its own, so the walk's memory never shares one with it.
    struct alignas(128) Shared {
        std::atomic<std::uint64_t> count{0};
        std::atomic<bool>          stop{false};
    };

    static void count_until_stopped(Shared* shared) noexcept {
        std::uint64_t n = 0;
        while (!shared->stop.load(std::memory_order_relaxed))
            shared->count.store(++n, std::memory_order_relaxed);
    }

    [[nodiscard]] static std::uint64_t clock() noexcept {
        return static_cast<std::uint64_t>(
            std::chrono::steady_clock::now().time_since_epoch().count());
    }

    void walk() noexcept {
        volatile std::uint8_t* m = memory_.get();
        std::size_t pos = position_;
        for (std::size_t i = 0; i < accesses_; ++i) {
            const std::uint8_t v = m[pos];
            m[pos] = static_cast<std::uint8_t>(v + 1);
            pos = (pos + STRIDE + v) & (MEMORY_BYTES - 1);
        }
        position_ = pos;
    }

    std::unique_ptr<std::uint8_t[]> memory_;
    std::unique_ptr<Shared>         shared_;
    std::thread                     counter_;
    std::size_t   position_   = 0;
    std::size_t   accesses_   = MIN_ACCESSES;
    std::uint64_t last_count_ = 0;
    std::uint64_t last_clock_ = 0;
};

}
