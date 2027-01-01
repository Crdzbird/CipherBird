#pragma once
/**
 * crypto::entropy::TrueRandom, random bytes that come from measured physical
 * noise instead of a stored seed.
 *
 * A generator such as the operating system's is seeded once and then
 * computes its output. TrueRandom measures a noise source again for every
 * 32 bytes it returns, so each block is backed by noise that did not exist
 * before the call. A copy of the process (fork, a virtual machine snapshot)
 * cannot repeat a block, because no block is computed from saved state
 * alone.
 *
 * How a block is made:
 *   1. Harvest 2048 raw samples from the source (processor timing jitter by
 *      default, see entropy_noise.hpp).
 *   2. Assess their low bytes with the SP 800-90B tests in
 *      entropy_health.hpp: the most-common-value and Markov estimates, the
 *      repetition-count test and the adaptive-proportion test. A chunk below
 *      the policy floor (2 bits of min-entropy per sample by default) or
 *      failing either test earns nothing and another is harvested.
 *   3. Credit a healthy chunk a quarter of a bit per sample, an eighth of
 *      the floor it had to measure, and keep harvesting until 320 bits are
 *      credited: the 256 the block carries and 64 more.
 *   4. Hash every sample of every chunk, credited or not, with BLAKE2b-512,
 *      reseed an SP 800-90A HMAC-DRBG (SHA-512) with the digest and with 32
 *      bytes from the operating system, and take the block from it.
 *
 * The operating system's bytes are mixed into every block and credited
 * nothing, so the output is never weaker than the system generator, and it
 * stays unpredictable if either of the two is sound.
 *
 * Honest limits. The estimate comes from two of the SP 800-90B estimators
 * over the low byte of each sample; it is a measurement, not a proof, and
 * this is not a validated SP 800-90B entropy source. The margin between
 * what is measured and what is credited is there because of that. It is
 * slow by design: about a millisecond per 32 bytes on an Apple M3, with a
 * second core kept busy for that long. Use it to make keys and seeds, not
 * to fill buffers. A source that stops passing its tests makes generate()
 * fail; it never falls back to unmeasured output. Not thread-safe: one
 * generator per thread, or an external lock.
 */
#include "entropy_drbg.hpp"
#include "entropy_health.hpp"
#include "entropy_noise.hpp"
#include "types.hpp"

#include <sodium.h>
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace crypto::entropy {

/// What TrueRandom requires of its noise source and how much it credits.
struct TrueRandomPolicy {
    /// Min-entropy per sample the estimators must measure before a chunk
    /// counts. At least 1.
    double min_bits_per_sample = 2.0;

    /// Entropy credited per sample of a chunk that passed. From 0.01 to a
    /// quarter of the floor above.
    double credited_bits_per_sample = 0.25;

    /// Chunks in a row that may fail before generate() gives up.
    std::size_t max_failed_chunks = 8;
};

struct TrueRandomStatus {
    std::string   source;
    std::size_t   work                = 0;
    std::uint64_t samples             = 0;
    std::uint64_t chunks_accepted     = 0;
    std::uint64_t chunks_rejected     = 0;
    std::uint64_t bytes_generated     = 0;
    double        credited_bits_total = 0.0;
    HealthReport  last_health;
    std::string   last_reason;
};

class TrueRandom {
public:
    static constexpr std::size_t CHUNK_SAMPLES         = 2048;
    static constexpr std::size_t CALIBRATION_SAMPLES   = 4096;
    static constexpr std::size_t BLOCK_BYTES           = 32;
    static constexpr std::size_t MAX_BYTES_PER_REQUEST = std::size_t{1} << 16;
    static constexpr double      BLOCK_CREDIT_BITS     = 8.0 * BLOCK_BYTES + 64.0;
    static constexpr double      CALIBRATION_MARGIN    = 1.25;

    /// A generator over the processor's timing jitter. Fails where the
    /// platform has no usable counter, or where the noise it measures stays
    /// below the policy however long a sample is made.
    [[nodiscard]] static Result<TrueRandom> create(TrueRandomPolicy policy = {}) {
        if (!JitterSource::supported())
            return Result<TrueRandom>::err(
                "TrueRandom: this platform has no counter fine enough to measure timing noise");
        auto source = std::make_unique<JitterSource>();
        if (!source->ready())
            return Result<TrueRandom>::err("TrueRandom: out of memory for the noise source");
        return with_source(std::move(source), policy);
    }

    /// A generator over a noise source of the caller's. The source is
    /// measured first and lengthened until it clears the policy floor with
    /// a quarter to spare.
    [[nodiscard]] static Result<TrueRandom> with_source(std::unique_ptr<NoiseSource> source,
                                                        TrueRandomPolicy policy = {}) {
        if (!source) return Result<TrueRandom>::err("TrueRandom: no noise source");
        if (auto why = invalid(policy); !why.empty()) return Result<TrueRandom>::err(why);
        TrueRandom t(std::move(source), policy);
        if (auto seeded = t.calibrate(); seeded.is_err())
            return Result<TrueRandom>::err(seeded.error().message);
        return Result<TrueRandom>::ok(std::move(t));
    }

    TrueRandom(const TrueRandom&)            = delete;
    TrueRandom& operator=(const TrueRandom&) = delete;
    TrueRandom(TrueRandom&&) noexcept            = default;
    TrueRandom& operator=(TrueRandom&&) noexcept = default;

    ~TrueRandom() { wipe(); }

    /// `n` bytes, each 32-byte block of them made from noise harvested
    /// during this call. Fails, returning nothing, when the source stops
    /// passing its health tests.
    [[nodiscard]] Result<SecureBuffer> generate(std::size_t n) {
        if (n == 0 || n > MAX_BYTES_PER_REQUEST)
            return Result<SecureBuffer>::err("TrueRandom: a request is 1 to 65536 bytes");
        if (!drbg_) return Result<SecureBuffer>::err("TrueRandom: used after being moved from");
        SecureBuffer out(n);
        for (std::size_t off = 0; off < n; off += BLOCK_BYTES) {
            if (auto seeded = reseed_from_noise(); seeded.is_err())
                return Result<SecureBuffer>::err(seeded.error().message);
            const std::size_t take = std::min(BLOCK_BYTES, n - off);
            auto block = drbg_->generate(take);
            if (block.is_err()) return Result<SecureBuffer>::err(block.error().message);
            std::memcpy(out.data() + off, block.value().data(), take);
        }
        bytes_generated_ += n;
        return Result<SecureBuffer>::ok(std::move(out));
    }

    [[nodiscard]] TrueRandomStatus status() const {
        TrueRandomStatus s;
        if (source_) {
            s.source = source_->name();
            s.work = source_->work();
        }
        s.samples = samples_;
        s.chunks_accepted = chunks_accepted_;
        s.chunks_rejected = chunks_rejected_;
        s.bytes_generated = bytes_generated_;
        s.credited_bits_total = credited_total_;
        s.last_health = last_health_;
        s.last_reason = last_reason_;
        return s;
    }

    [[nodiscard]] const TrueRandomPolicy& policy() const noexcept { return policy_; }

private:
    static constexpr std::size_t DIGEST_BYTES = 64;
    static constexpr std::size_t SYSTEM_BYTES = 32;

    TrueRandom(std::unique_ptr<NoiseSource> source, TrueRandomPolicy policy)
        : policy_(policy), source_(std::move(source)),
          raw_(CALIBRATION_SAMPLES * 8, 0), lows_(CALIBRATION_SAMPLES, 0) {}

    [[nodiscard]] static std::string invalid(const TrueRandomPolicy& p) {
        if (!(p.min_bits_per_sample >= 1.0 && p.min_bits_per_sample <= 8.0))
            return "TrueRandom: min_bits_per_sample must be between 1 and 8";
        if (!(p.credited_bits_per_sample >= 0.01 &&
              p.credited_bits_per_sample <= p.min_bits_per_sample / 4.0))
            return "TrueRandom: credited_bits_per_sample must be at least 0.01 and at most a "
                   "quarter of min_bits_per_sample";
        if (p.max_failed_chunks == 0) return "TrueRandom: max_failed_chunks must be at least 1";
        return {};
    }

    /// Empty when the samples satisfy `floor`; otherwise the first reason.
    [[nodiscard]] static std::string refusal(const HealthReport& h, double floor) {
        if (h.min_entropy_per_byte < floor)
            return "measured " + two_decimals(h.min_entropy_per_byte) +
                   " bits of min-entropy per sample where " + two_decimals(floor) +
                   " are required (most-common-value " + two_decimals(h.mcv_bits_per_byte) +
                   ", markov " + two_decimals(h.markov_bits_per_byte) + ")";
        if (!h.rct_passed)
            return "the repetition-count test failed, " + std::to_string(h.longest_run) +
                   " identical samples in a row where the cutoff is " +
                   std::to_string(h.rct_cutoff);
        if (!h.apt_passed)
            return "the adaptive-proportion test failed, one value filled " +
                   std::to_string(h.max_window_count) + " of " + std::to_string(h.apt_window) +
                   " samples where the cutoff is " + std::to_string(h.apt_cutoff);
        return {};
    }

    /// Takes `count` samples, absorbs all of them into `hash` and assesses
    /// their low bytes into last_health_. False when the source cannot start.
    [[nodiscard]] bool harvest(std::size_t count, crypto_generichash_state& hash) {
        const bool started = source_->begin();
        for (std::size_t i = 0; started && i < count; ++i) {
            const std::uint64_t raw = source_->sample();
            for (int b = 0; b < 8; ++b)
                raw_[8 * i + b] = static_cast<std::uint8_t>(raw >> (8 * b));
            lows_[i] = static_cast<std::uint8_t>(raw);
        }
        source_->end();
        if (!started) return false;
        samples_ += count;
        crypto_generichash_update(&hash, raw_.data(), 8 * count);
        last_health_ = assess_health({ lows_.data(), count }, policy_.min_bits_per_sample);
        wipe();
        return true;
    }

    [[nodiscard]] Result<void> cannot_start(crypto_generichash_state& hash) {
        sodium_memzero(&hash, sizeof hash);
        last_reason_ = "could not start";
        return Result<void>::err(std::string("TrueRandom: the noise source \"") +
                                 source_->name() + "\" could not start");
    }

    static void start_hash(crypto_generichash_state& hash, const char* label) {
        crypto_generichash_init(&hash, reinterpret_cast<const unsigned char*>(label),
                                std::strlen(label), DIGEST_BYTES);
    }

    /// Measures the source, lengthening it until it clears the floor with
    /// the calibration margin, then seeds the generator. The samples taken
    /// here are mixed in and credited nothing.
    [[nodiscard]] Result<void> calibrate() {
        crypto_generichash_state hash;
        start_hash(hash, "cipherbird-true-random-calibrate-v1");
        const double target = policy_.min_bits_per_sample * CALIBRATION_MARGIN;
        std::string why;
        for (;;) {
            if (!harvest(CALIBRATION_SAMPLES, hash)) return cannot_start(hash);
            why = refusal(last_health_, std::min(target, 8.0));
            if (why.empty()) break;
            if (!source_->lengthen()) {
                sodium_memzero(&hash, sizeof hash);
                last_reason_ = why;
                return Result<void>::err(std::string("TrueRandom: the noise source \"") +
                                         source_->name() + "\" is not usable, it " + why);
            }
        }
        std::uint8_t digest[DIGEST_BYTES];
        std::uint8_t system[SYSTEM_BYTES];
        crypto_generichash_final(&hash, digest, sizeof digest);
        randombytes_buf(system, sizeof system);
        static constexpr char kPersonal[] = "cipherbird-true-random-v1";
        auto d = HmacDrbg::instantiate(
            { digest, sizeof digest }, { system, sizeof system },
            { reinterpret_cast<const std::uint8_t*>(kPersonal), sizeof kPersonal - 1 });
        sodium_memzero(digest, sizeof digest);
        sodium_memzero(system, sizeof system);
        sodium_memzero(&hash, sizeof hash);
        if (d.is_err()) return Result<void>::err(d.error().message);
        drbg_ = std::make_unique<HmacDrbg>(std::move(d.value()));
        return Result<void>::ok();
    }

    /// Harvests chunks until one block's worth of entropy is credited and
    /// reseeds the generator from all of them and from the system.
    [[nodiscard]] Result<void> reseed_from_noise() {
        crypto_generichash_state hash;
        start_hash(hash, "cipherbird-true-random-block-v1");
        double credit = 0.0;
        std::size_t failed = 0;
        while (credit < BLOCK_CREDIT_BITS) {
            if (!harvest(CHUNK_SAMPLES, hash)) return cannot_start(hash);
            last_reason_ = refusal(last_health_, policy_.min_bits_per_sample);
            if (last_reason_.empty()) {
                const double earned = policy_.credited_bits_per_sample * CHUNK_SAMPLES;
                credit += earned;
                credited_total_ += earned;
                ++chunks_accepted_;
                failed = 0;
                continue;
            }
            ++chunks_rejected_;
            if (++failed >= policy_.max_failed_chunks) {
                sodium_memzero(&hash, sizeof hash);
                return Result<void>::err(
                    std::string("TrueRandom: the noise source \"") + source_->name() +
                    "\" failed its health tests " + std::to_string(failed) +
                    " times in a row and nothing was generated; last, it " + last_reason_);
            }
        }
        std::uint8_t digest[DIGEST_BYTES];
        std::uint8_t system[SYSTEM_BYTES];
        crypto_generichash_final(&hash, digest, sizeof digest);
        randombytes_buf(system, sizeof system);
        auto seeded = drbg_->reseed({ digest, sizeof digest }, { system, sizeof system });
        sodium_memzero(digest, sizeof digest);
        sodium_memzero(system, sizeof system);
        sodium_memzero(&hash, sizeof hash);
        return seeded;
    }

    void wipe() noexcept {
        if (!raw_.empty()) sodium_memzero(raw_.data(), raw_.size());
        if (!lows_.empty()) sodium_memzero(lows_.data(), lows_.size());
    }

    TrueRandomPolicy             policy_;
    std::unique_ptr<NoiseSource> source_;
    std::unique_ptr<HmacDrbg>    drbg_;
    std::vector<std::uint8_t>    raw_;
    std::vector<std::uint8_t>    lows_;
    HealthReport                 last_health_;
    std::string                  last_reason_;
    std::uint64_t samples_ = 0, chunks_accepted_ = 0, chunks_rejected_ = 0, bytes_generated_ = 0;
    double        credited_total_ = 0.0;
};

}
