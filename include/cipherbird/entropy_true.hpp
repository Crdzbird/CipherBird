#pragma once
/**
 * crypto::entropy::TrueRandom, random bytes that come from measured physical
 * noise instead of a stored seed.
 *
 * A generator such as the operating system's is seeded once and then
 * computes its output. TrueRandom measures a noise source again for every
 * 32 bytes it returns, so each block is made of noise that did not exist
 * before the call. A copy of the process (fork, a virtual machine snapshot)
 * cannot repeat a block, because no block is computed from saved state.
 *
 * How a block is made:
 *   1. Harvest one chunk of raw samples from the source (processor timing
 *      by default, see entropy_noise.hpp): 2048 under the default policy.
 *   2. Assess their low bytes with three SP 800-90B estimators from
 *      entropy_health.hpp, the most-common-value, Markov and lag prediction
 *      estimates, and with the repetition-count and adaptive-proportion
 *      tests. The lowest estimate counts. A chunk below the policy floor
 *      (2 bits of min-entropy per sample by default) or failing a test is
 *      dropped and another is harvested.
 *   3. Credit the chunk a quarter of a bit per sample, an eighth of the
 *      floor it had to measure: 512 bits, twice what the block carries.
 *      A machine whose noise stays under that floor is held to a floor of
 *      1 bit instead and credited an eighth of a bit, over a chunk of 4096
 *      samples: the same margin, at half the speed.
 *   4. Extract 256 bits from the chunk with a Toeplitz matrix
 *      (entropy_extract.hpp). By the leftover hash lemma those bits are
 *      within 2^-129 of perfectly uniform if the credit is right, whatever
 *      computing power an observer has.
 *   5. XOR them with 32 bytes from an SP 800-90A HMAC-DRBG (SHA-512) that
 *      has not seen this chunk: it holds every earlier chunk, and it is
 *      given 32 fresh bytes from the operating system and, where the
 *      processor has a hardware generator, 32 from that.
 *   6. Afterwards, hash every sample of the chunk and of the chunks that
 *      were dropped with BLAKE2b-512 and reseed the DRBG for later blocks.
 *
 * Two independent arguments cover each block. If the noise has the entropy
 * it is credited with, step 4 makes the block uniform without relying on
 * any hash function or on the operating system. If it does not, step 5
 * still makes the block as unpredictable as the system generator and the
 * DRBG. An attacker has to defeat both.
 *
 * Honest limits. Steps 2 and 3 are a measurement, not a proof: three of
 * the SP 800-90B estimators over the low byte of each sample, and a credit
 * far below what they report. Timing noise in a processor is partly
 * physical and partly the result of state nobody can observe, and no test
 * tells the two apart. This is not a validated SP 800-90B entropy source.
 * It is slow by design: about a millisecond per 32 bytes on an Apple M3,
 * with a second core kept busy for that long. Use it to make keys and
 * seeds, not to fill buffers. A source that stops passing its tests makes
 * generate() fail; it never falls back to unmeasured output. Not
 * thread-safe: one generator per thread, or an external lock.
 */
#include "entropy_drbg.hpp"
#include "entropy_extract.hpp"
#include "entropy_health.hpp"
#include "entropy_noise.hpp"
#include "types.hpp"

#include <sodium.h>
#include <algorithm>
#include <cmath>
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
    /// counts. From 1 to 8.
    double min_bits_per_sample = 2.0;

    /// Entropy credited per sample of a chunk that passed. From 0.01 to a
    /// quarter of the floor above. A lower credit makes every chunk longer,
    /// so that one chunk still carries 512 credited bits.
    double credited_bits_per_sample = 0.25;

    /// Chunks in a row that may fail before generate() gives up.
    std::size_t max_failed_chunks = 8;

    /// The default: a floor of 2 bits per sample, a credit of a quarter.
    [[nodiscard]] static constexpr TrueRandomPolicy standard() noexcept { return {}; }

    /// For a machine with little noise: a floor of 1 bit per sample and a
    /// credit of an eighth, so the credit is still an eighth of the floor
    /// and a block takes twice the samples.
    [[nodiscard]] static constexpr TrueRandomPolicy patient() noexcept { return {1.0, 0.125, 8}; }
};

struct TrueRandomStatus {
    std::string   source;
    std::string   cpu_rng;
    std::size_t   work                = 0;
    std::size_t   chunk_samples       = 0;
    std::uint64_t samples             = 0;
    std::uint64_t chunks_accepted     = 0;
    std::uint64_t chunks_rejected     = 0;
    std::uint64_t bytes_generated     = 0;
    double        credited_bits_total = 0.0;
    double        last_lag_bits       = 0.0;
    HealthReport  last_health;
    std::string   last_reason;
};

class TrueRandom {
public:
    static constexpr std::size_t CHUNK_SAMPLES         = 2048;
    static constexpr std::size_t CALIBRATION_SAMPLES   = 4096;
    static constexpr std::size_t BLOCK_BYTES           = ToeplitzExtractor::OUTPUT_BYTES;
    static constexpr std::size_t MAX_BYTES_PER_REQUEST = std::size_t{1} << 16;
    static constexpr double      BLOCK_CREDIT_BITS     = 16.0 * BLOCK_BYTES;
    static constexpr double      CALIBRATION_MARGIN    = 1.5;

    /// A generator over the processor's timing jitter under the standard
    /// policy, or under the patient one on a machine whose noise stays
    /// below the standard floor. Fails where the platform has no usable
    /// counter, or where the noise stays below the patient floor too.
    [[nodiscard]] static Result<TrueRandom> create() {
        auto source = jitter();
        if (source.is_err()) return Result<TrueRandom>::err(source.error().message);
        return with_source(std::move(source.value()));
    }

    /// A generator over the processor's timing jitter under exactly
    /// `policy`.
    [[nodiscard]] static Result<TrueRandom> create(TrueRandomPolicy policy) {
        auto source = jitter();
        if (source.is_err()) return Result<TrueRandom>::err(source.error().message);
        return with_source(std::move(source.value()), policy);
    }

    /// A generator over a noise source of the caller's, under the standard
    /// policy or, for a source that stays below its floor, the patient one.
    [[nodiscard]] static Result<TrueRandom> with_source(std::unique_ptr<NoiseSource> source) {
        return make(std::move(source), TrueRandomPolicy::standard(), true);
    }

    /// A generator over a noise source of the caller's under exactly
    /// `policy`. The source is measured first and lengthened until it
    /// clears the policy floor with half to spare. A chunk that later
    /// measures under the floor lengthens it again.
    [[nodiscard]] static Result<TrueRandom> with_source(std::unique_ptr<NoiseSource> source,
                                                        TrueRandomPolicy policy) {
        return make(std::move(source), policy, false);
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
        SecureBuffer block(BLOCK_BYTES);
        for (std::size_t off = 0; off < n; off += BLOCK_BYTES) {
            if (auto made = make_block(block.data()); made.is_err())
                return Result<SecureBuffer>::err(made.error().message);
            std::memcpy(out.data() + off, block.data(), std::min(BLOCK_BYTES, n - off));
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
        s.cpu_rng = CpuRng::name();
        s.chunk_samples = chunk_samples_;
        s.samples = samples_;
        s.chunks_accepted = chunks_accepted_;
        s.chunks_rejected = chunks_rejected_;
        s.bytes_generated = bytes_generated_;
        s.credited_bits_total = credited_total_;
        s.last_lag_bits = last_lag_bits_;
        s.last_health = last_health_;
        s.last_reason = last_reason_;
        return s;
    }

    [[nodiscard]] const TrueRandomPolicy& policy() const noexcept { return policy_; }

private:
    static constexpr std::size_t DIGEST_BYTES = 64;
    static constexpr std::size_t SYSTEM_BYTES = 32;
    static constexpr std::size_t EXTRA_BYTES  = 2 * SYSTEM_BYTES;

    /// Samples in one chunk: enough for a whole block's credit, in whole
    /// 64-bit words for the extractor.
    [[nodiscard]] static std::size_t chunk_for(const TrueRandomPolicy& p) noexcept {
        const auto needed =
            static_cast<std::size_t>(std::ceil(BLOCK_CREDIT_BITS / p.credited_bits_per_sample));
        return std::max(CHUNK_SAMPLES, (needed + 63) / 64 * 64);
    }

    TrueRandom(std::unique_ptr<NoiseSource> source, TrueRandomPolicy policy, bool may_be_patient)
        : policy_(policy), may_be_patient_(may_be_patient), source_(std::move(source)),
          chunk_samples_(chunk_for(policy)), extractor_(chunk_samples_),
          raw_(std::max(chunk_samples_, CALIBRATION_SAMPLES) * 8, 0),
          lows_(std::max(chunk_samples_, CALIBRATION_SAMPLES), 0) {}

    [[nodiscard]] static Result<std::unique_ptr<NoiseSource>> jitter() {
        using Source = std::unique_ptr<NoiseSource>;
        if (!JitterSource::supported())
            return Result<Source>::err(
                "TrueRandom: this platform has no counter fine enough to measure timing noise");
        auto source = std::make_unique<JitterSource>();
        if (!source->ready())
            return Result<Source>::err("TrueRandom: out of memory for the noise source");
        return Result<Source>::ok(std::move(source));
    }

    [[nodiscard]] static Result<TrueRandom> make(std::unique_ptr<NoiseSource> source,
                                                 TrueRandomPolicy policy, bool may_be_patient) {
        if (!source) return Result<TrueRandom>::err("TrueRandom: no noise source");
        if (auto why = invalid(policy); !why.empty()) return Result<TrueRandom>::err(why);
        TrueRandom t(std::move(source), policy, may_be_patient);
        if (auto seeded = t.calibrate(); seeded.is_err())
            return Result<TrueRandom>::err(seeded.error().message);
        return Result<TrueRandom>::ok(std::move(t));
    }

    /// Switches to the patient policy, with its longer chunk.
    void become_patient() {
        policy_ = TrueRandomPolicy::patient();
        may_be_patient_ = false;
        chunk_samples_ = chunk_for(policy_);
        extractor_ = ToeplitzExtractor(chunk_samples_);
        raw_.assign(std::max(chunk_samples_, CALIBRATION_SAMPLES) * 8, 0);
        lows_.assign(std::max(chunk_samples_, CALIBRATION_SAMPLES), 0);
    }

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

    /// Empty when the last harvest satisfies `floor`; otherwise the first
    /// reason it does not.
    [[nodiscard]] std::string refusal(double floor) const {
        const HealthReport& h = last_health_;
        const double measured = std::min(h.min_entropy_per_byte, last_lag_bits_);
        if (measured < floor)
            return "measured " + two_decimals(measured) +
                   " bits of min-entropy per sample where " + two_decimals(floor) +
                   " are required (most-common-value " + two_decimals(h.mcv_bits_per_byte) +
                   ", markov " + two_decimals(h.markov_bits_per_byte) + ", lag prediction " +
                   two_decimals(last_lag_bits_) + ")";
        if (!h.rct_passed)
            return "failed the repetition-count test, " + std::to_string(h.longest_run) +
                   " identical samples in a row where the cutoff is " +
                   std::to_string(h.rct_cutoff);
        if (!h.apt_passed)
            return "failed the adaptive-proportion test, one value filled " +
                   std::to_string(h.max_window_count) + " of " + std::to_string(h.apt_window) +
                   " samples where the cutoff is " + std::to_string(h.apt_cutoff);
        return {};
    }

    /// Takes `count` samples, absorbs all of them into `hash` and assesses
    /// their low bytes, which stay in lows_ for the caller to extract from
    /// and wipe. False when the source cannot start.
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
        last_lag_bits_ = lag_prediction_bits_per_byte({ lows_.data(), count });
        return true;
    }

    [[nodiscard]] Result<void> cannot_start(crypto_generichash_state& hash) {
        sodium_memzero(&hash, sizeof hash);
        wipe();
        last_reason_ = "could not start";
        return Result<void>::err(std::string("TrueRandom: the noise source \"") +
                                 source_->name() + "\" could not start");
    }

    static void start_hash(crypto_generichash_state& hash, const char* label) {
        crypto_generichash_init(&hash, reinterpret_cast<const unsigned char*>(label),
                                std::strlen(label), DIGEST_BYTES);
    }

    /// 32 bytes from the operating system, then 32 from the processor's
    /// hardware generator, or zeros where it has none or it failed.
    static void fill_extra(std::uint8_t* extra) noexcept {
        randombytes_buf(extra, SYSTEM_BYTES);
        if (!CpuRng::fill(extra + SYSTEM_BYTES, SYSTEM_BYTES))
            std::memset(extra + SYSTEM_BYTES, 0, SYSTEM_BYTES);
    }

    [[nodiscard]] static double target_of(const TrueRandomPolicy& p) noexcept {
        return std::min(p.min_bits_per_sample * CALIBRATION_MARGIN, 8.0);
    }

    /// Measures the source, lengthening it until it clears the floor by
    /// the calibration margin, then seeds the generator. A source that is
    /// as long as it can be and still falls short is measured once more
    /// under the patient policy where that is allowed, so that it is
    /// judged by that policy's floor and health-test cutoffs. The samples
    /// taken here are mixed in and credited nothing.
    [[nodiscard]] Result<void> calibrate() {
        crypto_generichash_state hash;
        start_hash(hash, "cipherbird-true-random-calibrate-v2");
        for (;;) {
            if (!harvest(CALIBRATION_SAMPLES, hash)) return cannot_start(hash);
            wipe();
            const std::string why = refusal(target_of(policy_));
            if (why.empty()) break;
            if (source_->lengthen()) continue;
            if (may_be_patient_) {
                become_patient();
                continue;
            }
            sodium_memzero(&hash, sizeof hash);
            last_reason_ = why;
            return Result<void>::err(std::string("TrueRandom: the noise source \"") +
                                     source_->name() + "\" is not usable, it " + why);
        }
        std::uint8_t digest[DIGEST_BYTES];
        std::uint8_t extra[EXTRA_BYTES];
        crypto_generichash_final(&hash, digest, sizeof digest);
        fill_extra(extra);
        static constexpr char kPersonal[] = "cipherbird-true-random-v2";
        auto d = HmacDrbg::instantiate(
            { digest, sizeof digest }, { extra, sizeof extra },
            { reinterpret_cast<const std::uint8_t*>(kPersonal), sizeof kPersonal - 1 });
        sodium_memzero(digest, sizeof digest);
        sodium_memzero(extra, sizeof extra);
        sodium_memzero(&hash, sizeof hash);
        if (d.is_err()) return Result<void>::err(d.error().message);
        drbg_ = std::make_unique<HmacDrbg>(std::move(d.value()));
        return Result<void>::ok();
    }

    /// One block of BLOCK_BYTES into `out`: the extraction of a chunk that
    /// passed, XORed with generator output that does not depend on it.
    [[nodiscard]] Result<void> make_block(std::uint8_t* out) {
        crypto_generichash_state hash;
        start_hash(hash, "cipherbird-true-random-block-v2");
        std::size_t failed = 0;
        for (;;) {
            if (!harvest(chunk_samples_, hash)) return cannot_start(hash);
            last_reason_ = refusal(policy_.min_bits_per_sample);
            if (last_reason_.empty()) break;
            wipe();
            ++chunks_rejected_;
            if (++failed >= policy_.max_failed_chunks) {
                sodium_memzero(&hash, sizeof hash);
                return Result<void>::err(
                    std::string("TrueRandom: the noise source \"") + source_->name() +
                    "\" failed its health tests " + std::to_string(failed) +
                    " times in a row and nothing was generated; last, it " + last_reason_);
            }
            (void)source_->lengthen();
        }
        auto extracted = extractor_.extract({ lows_.data(), chunk_samples_ });
        wipe();
        std::uint8_t extra[EXTRA_BYTES];
        fill_extra(extra);
        auto mask = drbg_->generate(BLOCK_BYTES, { extra, sizeof extra });
        sodium_memzero(extra, sizeof extra);
        std::uint8_t digest[DIGEST_BYTES];
        crypto_generichash_final(&hash, digest, sizeof digest);
        sodium_memzero(&hash, sizeof hash);
        auto reseeded = drbg_->reseed({ digest, sizeof digest });
        sodium_memzero(digest, sizeof digest);
        if (extracted.is_err()) return Result<void>::err(extracted.error().message);
        if (mask.is_err()) return Result<void>::err(mask.error().message);
        if (reseeded.is_err()) return reseeded;
        for (std::size_t i = 0; i < BLOCK_BYTES; ++i)
            out[i] = static_cast<std::uint8_t>(extracted.value()[i] ^ mask.value().data()[i]);
        sodium_memzero(extracted.value().data(), BLOCK_BYTES);
        credited_total_ += policy_.credited_bits_per_sample * static_cast<double>(chunk_samples_);
        ++chunks_accepted_;
        return Result<void>::ok();
    }

    void wipe() noexcept {
        if (!raw_.empty()) sodium_memzero(raw_.data(), raw_.size());
        if (!lows_.empty()) sodium_memzero(lows_.data(), lows_.size());
    }

    TrueRandomPolicy             policy_;
    bool                         may_be_patient_;
    std::unique_ptr<NoiseSource> source_;
    std::size_t                  chunk_samples_;
    ToeplitzExtractor            extractor_;
    std::unique_ptr<HmacDrbg>    drbg_;
    std::vector<std::uint8_t>    raw_;
    std::vector<std::uint8_t>    lows_;
    HealthReport                 last_health_;
    double                       last_lag_bits_ = 0.0;
    std::string                  last_reason_;
    std::uint64_t samples_ = 0, chunks_accepted_ = 0, chunks_rejected_ = 0, bytes_generated_ = 0;
    double        credited_total_ = 0.0;
};

}
