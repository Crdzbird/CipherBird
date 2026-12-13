/* The in-place AEAD functions behind MolecularVault's single-buffer seal:
 * XChaCha20-Poly1305, AES-256-GCM-SIV and the committing AEAD. A box sealed
 * in place opens with the copying decrypt and the other way round, at every
 * length around the block sizes, and a flipped bit anywhere is refused. */
#include "test_framework.hpp"

#include <cstring>
#include <vector>

using namespace test;

namespace {

using crypto::symmetric::Aes256GcmSiv;
using crypto::symmetric::CommittingAead;
using crypto::symmetric::XChaCha20Poly1305;

constexpr std::size_t kLengths[] = {0, 1, 15, 16, 17, 63, 64, 65, 1000};

std::vector<uint8_t> pattern(std::size_t n, uint8_t seed) {
    std::vector<uint8_t> v(n);
    for (std::size_t i = 0; i < n; ++i) v[i] = static_cast<uint8_t>(seed + i * 13);
    return v;
}

template <class Aead>
void check_both_ways(std::size_t lead, std::size_t tail) {
    const auto key = pattern(32, 3);
    const auto aad = pattern(11, 9);
    for (const std::size_t n : kLengths) {
        const auto pt = pattern(n, 5);
        std::vector<uint8_t> box(lead + n + tail, 0xEE);
        std::memcpy(box.data() + lead, pt.data(), n);
        REQUIRE(Aead::encrypt_in_place(box, key, aad).is_ok());
        auto opened = Aead::decrypt(box, key, aad);
        REQUIRE(opened.is_ok());
        CHECK(std::vector<uint8_t>(opened.value().span().begin(), opened.value().span().end()) == pt);

        auto sealed = Aead::encrypt(pt, key, aad);
        REQUIRE(sealed.is_ok());
        std::vector<uint8_t> copy(sealed.value().span().begin(), sealed.value().span().end());
        REQUIRE(copy.size() == lead + n + tail);
        REQUIRE(Aead::decrypt_in_place(copy, key, aad).is_ok());
        CHECK(std::vector<uint8_t>(copy.begin() + static_cast<std::ptrdiff_t>(lead),
                                   copy.begin() + static_cast<std::ptrdiff_t>(lead + n)) == pt);

        for (std::size_t at = 0; at < box.size(); at += 7) {
            std::vector<uint8_t> bad = box;
            bad[at] ^= 0x01;
            CHECK(Aead::decrypt_in_place(bad, key, aad).is_err());
        }
        std::vector<uint8_t> other_aad = box;
        CHECK(Aead::decrypt_in_place(other_aad, key, pattern(11, 10)).is_err());
    }
}

}

TEST("aead_in_place/xchacha20poly1305") {
    check_both_ways<XChaCha20Poly1305>(XChaCha20Poly1305::NONCE_BYTES, XChaCha20Poly1305::MAC_BYTES);
}

TEST("aead_in_place/aes256gcmsiv") {
    check_both_ways<Aes256GcmSiv>(Aes256GcmSiv::NONCE_BYTES, Aes256GcmSiv::TAG_BYTES);
}

TEST("aead_in_place/committing") {
    check_both_ways<CommittingAead>(CommittingAead::COMMIT_BYTES + XChaCha20Poly1305::NONCE_BYTES,
                                    XChaCha20Poly1305::MAC_BYTES);
}

TEST("aead_in_place/xchacha-failure-leaves-no-plaintext") {
    const auto key = pattern(32, 3);
    const auto pt = pattern(64, 5);
    std::vector<uint8_t> box(XChaCha20Poly1305::NONCE_BYTES + pt.size() + XChaCha20Poly1305::MAC_BYTES);
    std::memcpy(box.data() + XChaCha20Poly1305::NONCE_BYTES, pt.data(), pt.size());
    REQUIRE(XChaCha20Poly1305::encrypt_in_place(box, key).is_ok());
    box.back() ^= 0x01;
    REQUIRE(XChaCha20Poly1305::decrypt_in_place(box, key).is_err());
    const auto body = std::vector<uint8_t>(box.begin() + XChaCha20Poly1305::NONCE_BYTES,
                                           box.end() - XChaCha20Poly1305::MAC_BYTES);
    CHECK(body != pt);
}

TEST("aead_in_place/rejects-short-boxes-and-bad-keys") {
    const auto key = pattern(32, 3);
    std::vector<uint8_t> tiny(10);
    CHECK(XChaCha20Poly1305::encrypt_in_place(tiny, key).is_err());
    CHECK(Aes256GcmSiv::encrypt_in_place(tiny, key).is_err());
    CHECK(CommittingAead::encrypt_in_place(std::span<uint8_t>(tiny).first(8), key).is_err());
    CHECK(XChaCha20Poly1305::decrypt_in_place(tiny, key).is_err());
    CHECK(Aes256GcmSiv::decrypt_in_place(tiny, key).is_err());
    CHECK(CommittingAead::decrypt_in_place(tiny, key).is_err());
    std::vector<uint8_t> box(100);
    const auto short_key = pattern(31, 3);
    CHECK(XChaCha20Poly1305::encrypt_in_place(box, short_key).is_err());
    CHECK(Aes256GcmSiv::encrypt_in_place(box, short_key).is_err());
    CHECK(CommittingAead::encrypt_in_place(box, short_key).is_err());
}

void run_tests_aead_in_place() {
    RUN("aead_in_place/xchacha20poly1305");
    RUN("aead_in_place/aes256gcmsiv");
    RUN("aead_in_place/committing");
    RUN("aead_in_place/xchacha-failure-leaves-no-plaintext");
    RUN("aead_in_place/rejects-short-boxes-and-bad-keys");
}
