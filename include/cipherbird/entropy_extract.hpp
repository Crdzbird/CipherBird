#pragma once
/**
 * crypto::entropy::ToeplitzExtractor, a randomness extractor whose output
 * is uniform by a counting argument and not by the strength of a hash.
 *
 * It multiplies the input, read as a vector of n bits, by a fixed 256 by n
 * binary matrix whose entry (i, j) is bit i + j of one seed of n + 255 bits
 * (a Toeplitz, or Hankel, matrix). Over the choice of seed this is a
 * universal family of hash functions: two different inputs collide with
 * probability exactly 2^-256.
 *
 * The leftover hash lemma then says what no cryptographic hash can: if the
 * input has k bits of min-entropy, the 256 output bits are within
 * 2^-(1 + (k - 256) / 2) of perfectly uniform in statistical distance,
 * against an observer with unlimited computing power. With the 512 bits
 * TrueRandom credits before it extracts, that is 2^-129.
 *
 * Two conditions carry the proof, and neither is a property of this code.
 * The input must really have the min-entropy it is credited with, and the
 * seed must be independent of the input. The seed here is public and fixed:
 * BLAKE2b-512 in counter mode over a label, chosen before any noise is
 * measured, so the noise cannot depend on it. The lemma holds for all but a
 * negligible fraction of seeds; this one is not special.
 *
 * The map is linear over GF(2) on purpose. It is not a hash for any other
 * use: it does not hide its input and it is trivial to find collisions
 * for a known seed.
 */
#include "types.hpp"

#include <sodium.h>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace crypto::entropy {

class ToeplitzExtractor {
public:
    static constexpr std::size_t OUTPUT_BYTES = 32;

    /// An extractor for inputs of exactly `input_bytes` bytes, a multiple
    /// of 8.
    explicit ToeplitzExtractor(std::size_t input_bytes)
        : words_(input_bytes / 8), seed_(input_bytes / 8 + OUTPUT_BYTES / 8, 0) {
        static constexpr char kLabel[] = "cipherbird-toeplitz-seed-v1";
        std::uint8_t block[64];
        for (std::size_t w = 0; w < seed_.size(); ++w) {
            if (w % 8 == 0) {
                std::uint8_t counter[8];
                const std::uint64_t index = w / 8;
                for (int b = 0; b < 8; ++b) counter[b] = static_cast<std::uint8_t>(index >> (8 * b));
                crypto_generichash(block, sizeof block, counter, sizeof counter,
                                   reinterpret_cast<const unsigned char*>(kLabel),
                                   sizeof kLabel - 1);
            }
            seed_[w] = load(block + 8 * (w % 8));
        }
    }

    [[nodiscard]] std::size_t input_bytes() const noexcept { return 8 * words_; }

    /// The 256 extracted bits of `input`. An input of any other length than
    /// input_bytes() is refused, because the proof is for one matrix.
    [[nodiscard]] Result<std::array<std::uint8_t, OUTPUT_BYTES>>
    extract(std::span<const std::uint8_t> input) const {
        using Out = std::array<std::uint8_t, OUTPUT_BYTES>;
        if (input.size() != input_bytes() || words_ == 0)
            return Result<Out>::err("ToeplitzExtractor: the input must be exactly " +
                                    std::to_string(input_bytes()) + " bytes");
        Out out{};
        for (std::size_t i = 0; i < 8 * OUTPUT_BYTES; ++i) {
            const std::size_t skip = i / 64;
            const unsigned shift = static_cast<unsigned>(i % 64);
            std::uint64_t acc = 0;
            for (std::size_t w = 0; w < words_; ++w) {
                std::uint64_t window = seed_[w + skip] >> shift;
                if (shift != 0) window |= seed_[w + skip + 1] << (64 - shift);
                acc ^= window & load(input.data() + 8 * w);
            }
            out[i / 8] = static_cast<std::uint8_t>(out[i / 8] | (parity(acc) << (i % 8)));
        }
        return Result<Out>::ok(out);
    }

private:
    [[nodiscard]] static std::uint64_t load(const std::uint8_t* p) noexcept {
        std::uint64_t v = 0;
        for (int b = 0; b < 8; ++b) v |= static_cast<std::uint64_t>(p[b]) << (8 * b);
        return v;
    }

    [[nodiscard]] static unsigned parity(std::uint64_t v) noexcept {
        v ^= v >> 32;
        v ^= v >> 16;
        v ^= v >> 8;
        v ^= v >> 4;
        v ^= v >> 2;
        v ^= v >> 1;
        return static_cast<unsigned>(v & 1);
    }

    std::size_t                words_;
    std::vector<std::uint64_t> seed_;
};

}
