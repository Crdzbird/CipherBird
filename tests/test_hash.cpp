#include <type_traits>
#include "test_framework.hpp"
#include <algorithm>
#include <array>
using namespace test;

TEST("hash/blake2b/one-shot") {
    auto r = crypto::hash::Blake2b::digest("hello");
    CHECK_OK(r);
    CHECK(r.value().size() == 64);
}

TEST("hash/blake2b/deterministic") {
    auto a = crypto::hash::Blake2b::digest("same input");
    auto b = crypto::hash::Blake2b::digest("same input");
    REQUIRE(a.is_ok()); REQUIRE(b.is_ok());
    CHECK(a.value().to_hex() == b.value().to_hex());
}

TEST("hash/blake2b/different-inputs") {
    auto a = crypto::hash::Blake2b::digest("aaa");
    auto b = crypto::hash::Blake2b::digest("aab");
    REQUIRE(a.is_ok()); REQUIRE(b.is_ok());
    CHECK(a.value().to_hex() != b.value().to_hex());
}

TEST("hash/blake2b/streaming-equals-oneshot") {
    std::string_view msg = "The quick brown fox jumps over the lazy dog";
    auto one = crypto::hash::Blake2b::digest(msg);
    REQUIRE(one.is_ok());

    crypto::hash::Blake2b::Stream st;
    st.update(sv2sp(msg.substr(0, 10)));
    st.update(sv2sp(msg.substr(10)));
    auto two = st.finalize();
    CHECK(one.value().to_hex() == two.to_hex());
}

TEST("hash/blake2b/keyed") {
    auto key = crypto::random_bytes(32);
    auto a   = crypto::hash::Blake2b::keyed(sv2sp("msg"), key.span());
    auto b   = crypto::hash::Blake2b::keyed(sv2sp("msg"), key.span());
    REQUIRE(a.is_ok()); REQUIRE(b.is_ok());
    CHECK(a.value().to_hex() == b.value().to_hex());
    static_assert(std::is_same_v<decltype(a.value()), crypto::SecureBuffer&>);

    auto key2 = crypto::random_bytes(32);
    auto c    = crypto::hash::Blake2b::keyed(sv2sp("msg"), key2.span());
    REQUIRE(c.is_ok());
    CHECK(a.value().to_hex() != c.value().to_hex());
    CHECK_ERR(crypto::hash::Blake2b::keyed(sv2sp("msg"), sv2sp("short")));
}

TEST("hash/digest/unkeyed-outputs-are-plain-and-keyed-stay-locked") {
    auto sha = crypto::hash::Sha256::digest("abc");
    auto b2  = crypto::hash::Blake2b::digest("abc");
    static_assert(std::is_same_v<decltype(sha.value()), crypto::Digest&>);
    static_assert(std::is_same_v<decltype(b2.value()), crypto::Digest&>);
    REQUIRE(sha.is_ok());
    CHECK(sha.value().to_hex() ==
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    auto key = crypto::random_bytes(32);
    auto mac = crypto::hash::HmacSha256::compute(sv2sp("abc"), key.span());
    static_assert(std::is_same_v<decltype(mac.value()), crypto::SecureBuffer&>);
    crypto::hash::Sha256::Stream st;
    st.update(sv2sp("ab"));
    st.update(sv2sp("c"));
    CHECK(st.finalize() == sha.value());
}

TEST("hash/sha256/known-vector") {
    // SHA-256("") starts with e3b0c442
    auto r = crypto::hash::Sha256::digest("");
    REQUIRE(r.is_ok());
    CHECK(r.value().to_hex().substr(0, 8) == "e3b0c442");
}

TEST("hash/sha256/deterministic") {
    auto a = crypto::hash::Sha256::digest("cryptolib");
    auto b = crypto::hash::Sha256::digest("cryptolib");
    REQUIRE(a.is_ok()); REQUIRE(b.is_ok());
    CHECK(a.value().to_hex() == b.value().to_hex());
}

TEST("hash/sha512/known-vector") {
    // SHA-512("") starts with cf83e135
    auto r = crypto::hash::Sha512::digest("");
    REQUIRE(r.is_ok());
    CHECK(r.value().to_hex().substr(0, 8) == "cf83e135");
    CHECK(r.value().size() == 64);
}

TEST("hash/argon2id/basic-kdf") {
    uint8_t salt_data[16] = {};
    auto r = crypto::hash::Argon2id::derive_key(
        "password", {salt_data, 16}, 32,
        crypto_pwhash_OPSLIMIT_MIN, crypto_pwhash_MEMLIMIT_MIN);
    CHECK_OK(r);
    CHECK(r.value().size() == 32);
}

TEST("hash/argon2id/deterministic") {
    uint8_t salt_data[16] = {};
    std::span<const uint8_t> s{salt_data, 16};
    auto a = crypto::hash::Argon2id::derive_key("pw", s, 32,
        crypto_pwhash_OPSLIMIT_MIN, crypto_pwhash_MEMLIMIT_MIN);
    auto b = crypto::hash::Argon2id::derive_key("pw", s, 32,
        crypto_pwhash_OPSLIMIT_MIN, crypto_pwhash_MEMLIMIT_MIN);
    REQUIRE(a.is_ok()); REQUIRE(b.is_ok());
    CHECK(a.value().to_hex() == b.value().to_hex());
}

TEST("hash/argon2id/different-passwords") {
    uint8_t salt_data[16] = {};
    std::span<const uint8_t> s{salt_data, 16};
    auto a = crypto::hash::Argon2id::derive_key("pw1", s, 32,
        crypto_pwhash_OPSLIMIT_MIN, crypto_pwhash_MEMLIMIT_MIN);
    auto b = crypto::hash::Argon2id::derive_key("pw2", s, 32,
        crypto_pwhash_OPSLIMIT_MIN, crypto_pwhash_MEMLIMIT_MIN);
    REQUIRE(a.is_ok()); REQUIRE(b.is_ok());
    CHECK(a.value().to_hex() != b.value().to_hex());
}

TEST("hash/hmac-sha512/basic") {
    auto key = crypto::random_bytes(crypto::hash::HmacSha512::KEY_BYTES);
    auto r = crypto::hash::HmacSha512::compute(sv2sp("message"), key.span());
    CHECK_OK(r);
    CHECK(r.value().size() == 64);
}

TEST("hash/hmac-sha512/key-dependent") {
    auto k1 = crypto::random_bytes(crypto::hash::HmacSha512::KEY_BYTES);
    auto k2 = crypto::random_bytes(crypto::hash::HmacSha512::KEY_BYTES);
    auto a = crypto::hash::HmacSha512::compute(sv2sp("msg"), k1.span());
    auto b = crypto::hash::HmacSha512::compute(sv2sp("msg"), k2.span());
    REQUIRE(a.is_ok()); REQUIRE(b.is_ok());
    CHECK(a.value().to_hex() != b.value().to_hex());
}

// ─── BLAKE3 tests ────────────────────────────────────────────────────────────
#ifdef CIPHERBIRD_HAS_BLAKE3

TEST("hash/blake3/one-shot") {
    auto r = crypto::hash::Blake3::digest("hello");
    CHECK_OK(r);
    CHECK(r.value().size() == 32);
}

TEST("hash/blake3/deterministic") {
    auto a = crypto::hash::Blake3::digest("same input");
    auto b = crypto::hash::Blake3::digest("same input");
    REQUIRE(a.is_ok()); REQUIRE(b.is_ok());
    CHECK(a.value().to_hex() == b.value().to_hex());
}

TEST("hash/blake3/different-inputs") {
    auto a = crypto::hash::Blake3::digest("aaa");
    auto b = crypto::hash::Blake3::digest("aab");
    REQUIRE(a.is_ok()); REQUIRE(b.is_ok());
    CHECK(a.value().to_hex() != b.value().to_hex());
}

TEST("hash/blake3/known-vector") {
    // BLAKE3("") known first 8 hex chars: af1349b9
    auto r = crypto::hash::Blake3::digest("");
    REQUIRE(r.is_ok());
    CHECK(r.value().to_hex().substr(0, 8) == "af1349b9");
}

TEST("hash/blake3/extendable-output") {
    auto r32 = crypto::hash::Blake3::digest("test", 32);
    auto r64 = crypto::hash::Blake3::digest("test", 64);
    REQUIRE(r32.is_ok()); REQUIRE(r64.is_ok());
    CHECK(r32.value().size() == 32);
    CHECK(r64.value().size() == 64);
    // First 32 bytes of 64-byte output should equal the 32-byte output
    CHECK(r64.value().to_hex().substr(0, 64) == r32.value().to_hex());
}

TEST("hash/blake3/keyed-mac") {
    auto key = crypto::random_bytes(32);
    auto a = crypto::hash::Blake3::keyed(sv2sp("message"), key.span());
    auto b = crypto::hash::Blake3::keyed(sv2sp("message"), key.span());
    REQUIRE(a.is_ok()); REQUIRE(b.is_ok());
    CHECK(a.value().to_hex() == b.value().to_hex());

    // Different key → different MAC
    auto key2 = crypto::random_bytes(32);
    auto c = crypto::hash::Blake3::keyed(sv2sp("message"), key2.span());
    REQUIRE(c.is_ok());
    CHECK(a.value().to_hex() != c.value().to_hex());
}

TEST("hash/blake3/keyed-bad-key-length") {
    auto key16 = crypto::random_bytes(16);
    auto r = crypto::hash::Blake3::keyed(sv2sp("msg"), key16.span());
    CHECK_ERR(r);
}

TEST("hash/blake3/derive-key") {
    auto ikm = crypto::random_bytes(64);
    auto a = crypto::hash::Blake3::derive_key("cryptolib test context", ikm.span(), 32);
    auto b = crypto::hash::Blake3::derive_key("cryptolib test context", ikm.span(), 32);
    REQUIRE(a.is_ok()); REQUIRE(b.is_ok());
    CHECK(a.value().to_hex() == b.value().to_hex());

    // Different context → different key
    auto c = crypto::hash::Blake3::derive_key("other context", ikm.span(), 32);
    REQUIRE(c.is_ok());
    CHECK(a.value().to_hex() != c.value().to_hex());
}

TEST("hash/blake3/streaming-equals-oneshot") {
    std::string_view msg = "The quick brown fox jumps over the lazy dog";
    auto one = crypto::hash::Blake3::digest(msg);
    REQUIRE(one.is_ok());

    crypto::hash::Blake3::Stream st;
    st.update(sv2sp(msg.substr(0, 10)));
    st.update(sv2sp(msg.substr(10)));
    auto two = st.finalize();
    CHECK(one.value().to_hex() == two.to_hex());
}

TEST("hash/blake3/keyed-stream-refuses-plain-finalize") {
    auto key = crypto::random_bytes(32);
    crypto::hash::Blake3::Stream keyed(key.span());
    keyed.update(sv2sp("payload"));
    CHECK(keyed.keyed());
    bool refused = false;
    try { (void)keyed.finalize_digest(); } catch (const std::runtime_error&) { refused = true; }
    CHECK(refused);
    auto mac = keyed.finalize();
    static_assert(std::is_same_v<decltype(mac), crypto::SecureBuffer>);
    CHECK(mac.size() == 32);

    crypto::hash::Blake3::Stream plain;
    plain.update(sv2sp("payload"));
    CHECK(!plain.keyed());
    auto one = crypto::hash::Blake3::digest("payload");
    REQUIRE(one.is_ok());
    CHECK(plain.finalize_digest() == one.value());
}

TEST("hash/blake3/streaming-keyed") {
    auto key = crypto::random_bytes(32);
    auto one = crypto::hash::Blake3::keyed(sv2sp("hello world"), key.span());
    REQUIRE(one.is_ok());

    crypto::hash::Blake3::Stream st(key.span());
    st.update(sv2sp("hello "));
    st.update(sv2sp("world"));
    auto two = st.finalize();
    CHECK(one.value().to_hex() == two.to_hex());
}

#endif // CIPHERBIRD_HAS_BLAKE3

// ─── HMAC-SHA256 tests ───────────────────────────────────────────────────────

TEST("hash/hmac-sha256/basic") {
    auto key = crypto::random_bytes(crypto::hash::HmacSha256::KEY_BYTES);
    auto r = crypto::hash::HmacSha256::compute(sv2sp("message"), key.span());
    CHECK_OK(r);
    CHECK(r.value().size() == 32);
}

TEST("hash/hmac-sha256/verify") {
    auto key = crypto::random_bytes(crypto::hash::HmacSha256::KEY_BYTES);
    auto r = crypto::hash::HmacSha256::compute(sv2sp("message"), key.span());
    REQUIRE(r.is_ok());
    CHECK(crypto::hash::HmacSha256::verify(sv2sp("message"), r.value().span(), key.span()));
    CHECK(!crypto::hash::HmacSha256::verify(sv2sp("tampered"), r.value().span(), key.span()));
}

// ─── HKDF-SHA256 tests ──────────────────────────────────────────────────────

TEST("hkdf/extract-expand-basic") {
    auto ikm = crypto::random_bytes(32);
    auto salt = crypto::random_bytes(32);
    auto prk = crypto::hash::HkdfSha256::extract(salt.span(), ikm.span());
    REQUIRE(prk.is_ok());
    CHECK(prk.value().size() == 32);

    auto okm = crypto::hash::HkdfSha256::expand(prk.value().span(), "test info", 64);
    REQUIRE(okm.is_ok());
    CHECK(okm.value().size() == 64);
}

TEST("hkdf/deterministic") {
    auto ikm = crypto::random_bytes(32);
    auto salt = crypto::random_bytes(16);
    auto a = crypto::hash::HkdfSha256::derive(ikm.span(), salt.span(), "ctx", 48);
    auto b = crypto::hash::HkdfSha256::derive(ikm.span(), salt.span(), "ctx", 48);
    REQUIRE(a.is_ok()); REQUIRE(b.is_ok());
    CHECK(a.value().to_hex() == b.value().to_hex());
}

TEST("hkdf/different-info-different-output") {
    auto ikm = crypto::random_bytes(32);
    auto salt = crypto::random_bytes(16);
    auto a = crypto::hash::HkdfSha256::derive(ikm.span(), salt.span(), "info-a", 32);
    auto b = crypto::hash::HkdfSha256::derive(ikm.span(), salt.span(), "info-b", 32);
    REQUIRE(a.is_ok()); REQUIRE(b.is_ok());
    CHECK(a.value().to_hex() != b.value().to_hex());
}

TEST("hkdf/empty-salt-works") {
    auto ikm = crypto::random_bytes(32);
    std::span<const uint8_t> empty_salt{};
    auto r = crypto::hash::HkdfSha256::derive(ikm.span(), empty_salt, "info", 32);
    CHECK_OK(r);
    CHECK(r.value().size() == 32);
}

TEST("hkdf/long-output") {
    auto ikm = crypto::random_bytes(32);
    auto salt = crypto::random_bytes(16);
    // Request 255 * 32 = 8160 bytes (maximum allowed)
    auto r = crypto::hash::HkdfSha256::derive(ikm.span(), salt.span(), "long", 8160);
    CHECK_OK(r);
    CHECK(r.value().size() == 8160);
}

TEST("hkdf/too-long-output-fails") {
    auto ikm = crypto::random_bytes(32);
    auto salt = crypto::random_bytes(16);
    auto r = crypto::hash::HkdfSha256::derive(ikm.span(), salt.span(), "fail", 8161);
    CHECK_ERR(r);
}

TEST("hkdf/rfc5869-test-vector-1") {
    // RFC 5869 Test Case 1 (HKDF-SHA256)
    uint8_t ikm_data[22];  std::memset(ikm_data, 0x0b, 22);
    uint8_t salt_data[] = { 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
                            0x08,0x09,0x0a,0x0b,0x0c };
    uint8_t info_data[] = { 0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9 };

    auto prk = crypto::hash::HkdfSha256::extract(
        {salt_data, sizeof(salt_data)}, {ikm_data, sizeof(ikm_data)});
    REQUIRE(prk.is_ok());
    CHECK(prk.value().to_hex() == "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");

    auto okm = crypto::hash::HkdfSha256::expand(
        prk.value().span(), {info_data, sizeof(info_data)}, 42);
    REQUIRE(okm.is_ok());
    CHECK(okm.value().to_hex() == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
}

// RFC 4231 test case 6: a 131-byte key, longer than the SHA-512 block, which
// HMAC must hash before use. The one-shot libsodium call would read 32 bytes.
TEST("hash/hmac-sha512/rfc4231-case6-long-key") {
    std::vector<uint8_t> key(131, 0xaa);
    auto r = crypto::hash::HmacSha512::compute(
        sv2sp("Test Using Larger Than Block-Size Key - Hash Key First"), key);
    REQUIRE(r.is_ok());
    CHECK(r.value().to_hex() ==
          "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352"
          "6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598");
    CHECK(crypto::hash::HmacSha512::verify(
        sv2sp("Test Using Larger Than Block-Size Key - Hash Key First"), r.value().span(), key));
    key[130] ^= 1;
    CHECK(!crypto::hash::HmacSha512::verify(
        sv2sp("Test Using Larger Than Block-Size Key - Hash Key First"), r.value().span(), key));
}

TEST("hash/secret-digest/matches-public-digest") {
    auto msg = sv2sp("a PIN the app must not leave on the heap");
    CHECK(crypto::hash::Sha256::secret_digest(msg).value().to_hex() ==
          crypto::hash::Sha256::digest(msg).value().to_hex());
    CHECK(crypto::hash::Sha512::secret_digest(msg).value().to_hex() ==
          crypto::hash::Sha512::digest(msg).value().to_hex());
    CHECK(crypto::hash::Blake2b::secret_digest(msg).value().to_hex() ==
          crypto::hash::Blake2b::digest(msg).value().to_hex());
    CHECK(crypto::hash::Blake3::secret_digest(msg, 40).value().to_hex() ==
          crypto::hash::Blake3::digest(msg, 40).value().to_hex());
}

// A context passed as a view into a longer string has no NUL after it; the
// derivation must use exactly the viewed bytes.
TEST("hash/blake3/derive-key-context-without-terminator") {
    const std::string longer = "cryptolib/test/context-v1 trailing bytes that are not part of it";
    std::string_view view(longer.data(), 25);
    auto a = crypto::hash::Blake3::derive_key(view, sv2sp("ikm"));
    auto b = crypto::hash::Blake3::derive_key(std::string(view), sv2sp("ikm"));
    REQUIRE(a.is_ok()); REQUIRE(b.is_ok());
    CHECK(a.value().to_hex() == b.value().to_hex());
}

TEST("hash/argon2id/policy-ceiling") {
    using A = crypto::hash::Argon2id;
    CHECK(A::within_policy(crypto_pwhash_OPSLIMIT_SENSITIVE, crypto_pwhash_MEMLIMIT_SENSITIVE));
    CHECK(A::within_policy(A::POLICY_MAX_OPS, A::POLICY_MAX_MEM_BYTES));
    CHECK(!A::within_policy(A::POLICY_MAX_OPS + 1, crypto_pwhash_MEMLIMIT_INTERACTIVE));
    CHECK(!A::within_policy(2, A::POLICY_MAX_MEM_BYTES + 1));
    CHECK(!A::within_policy(0, crypto_pwhash_MEMLIMIT_INTERACTIVE));
    CHECK(!A::within_policy(2, 0));
    auto phc = A::hash_password_str("pw", crypto_pwhash_OPSLIMIT_INTERACTIVE, crypto_pwhash_MEMLIMIT_INTERACTIVE);
    REQUIRE(phc.is_ok());
    const std::string padded = phc.value() + "trailing";
    CHECK(A::verify_str("pw", std::string_view(padded.data(), phc.value().size())));
    CHECK(!A::verify_str("pw", std::string(crypto_pwhash_STRBYTES + 4, 'x')));
}

/// Compares detail/sha2.hpp with libsodium, a separate implementation when
/// libcrypto does the hashing.
template <class State, std::size_t N>
static bool same_sha2(int (*reference)(unsigned char*, const unsigned char*, unsigned long long),
                      std::span<const uint8_t> msg, std::size_t chunk) {
    std::array<uint8_t, N> want{}, got{};
    reference(want.data(), msg.data(), msg.size());
    State h;
    for (std::size_t at = 0; at < msg.size(); at += chunk)
        h.update(msg.subspan(at, std::min(chunk, msg.size() - at)));
    h.final(got.data());
    return want == got;
}

static std::vector<uint8_t> counting_bytes(std::size_t n, uint8_t step) {
    std::vector<uint8_t> v(n);
    for (std::size_t i = 0; i < n; ++i) v[i] = static_cast<uint8_t>(i * step + (i >> 8));
    return v;
}

TEST("hash/sha2/matches-libsodium-at-every-length") {
    const auto msg = counting_bytes(600, 7);
    bool same = true;
    for (std::size_t n = 0; n <= msg.size(); ++n) {
        const std::span<const uint8_t> m{ msg.data(), n };
        for (const std::size_t chunk : { std::size_t{1}, std::size_t{63}, std::size_t{1000} }) {
            same = same && same_sha2<crypto::detail::Sha256State, 32>(crypto_hash_sha256, m, chunk);
            same = same && same_sha2<crypto::detail::Sha512State, 64>(crypto_hash_sha512, m, chunk);
        }
    }
    CHECK(same);
}

TEST("hash/sha2/matches-libsodium-on-a-large-unaligned-input") {
    const auto msg = counting_bytes((std::size_t{5} << 20) + 3, 11);
    const std::span<const uint8_t> m{ msg.data() + 1, msg.size() - 1 };
    CHECK((same_sha2<crypto::detail::Sha256State, 32>(crypto_hash_sha256, m, 100003)));
    CHECK((same_sha2<crypto::detail::Sha512State, 64>(crypto_hash_sha512, m, 100003)));
}

TEST("hash/hmac-sha2/matches-libsodium-for-every-key-length") {
    const auto msg = counting_bytes(300, 5);
    const auto key = counting_bytes(300, 13);
    bool same = true;
    for (std::size_t k = 0; k <= key.size(); ++k) {
        const std::size_t n = (k * 37) % msg.size();
        std::array<uint8_t, 32> want256{}, got256{};
        std::array<uint8_t, 64> want512{}, got512{};
        crypto_auth_hmacsha256_state s256;
        crypto_auth_hmacsha256_init(&s256, key.data(), k);
        crypto_auth_hmacsha256_update(&s256, msg.data(), n);
        crypto_auth_hmacsha256_final(&s256, want256.data());
        crypto_auth_hmacsha512_state s512;
        crypto_auth_hmacsha512_init(&s512, key.data(), k);
        crypto_auth_hmacsha512_update(&s512, msg.data(), n);
        crypto_auth_hmacsha512_final(&s512, want512.data());
        crypto::detail::HmacSha256State h256({ key.data(), k });
        h256.update({ msg.data(), n / 2 });
        h256.update({ msg.data() + n / 2, n - n / 2 });
        h256.final(got256.data());
        crypto::detail::HmacSha512State h512({ key.data(), k });
        h512.update({ msg.data(), n });
        h512.final(got512.data());
        same = same && want256 == got256 && want512 == got512;
    }
    CHECK(same);
}

void run_tests_hash() {
    RUN("hash/sha2/matches-libsodium-at-every-length");
    RUN("hash/sha2/matches-libsodium-on-a-large-unaligned-input");
    RUN("hash/hmac-sha2/matches-libsodium-for-every-key-length");
    RUN("hash/hmac-sha512/rfc4231-case6-long-key");
    RUN("hash/secret-digest/matches-public-digest");
    RUN("hash/blake3/derive-key-context-without-terminator");
    RUN("hash/argon2id/policy-ceiling");
    RUN("hash/blake2b/one-shot");
    RUN("hash/blake2b/deterministic");
    RUN("hash/blake2b/different-inputs");
    RUN("hash/blake2b/streaming-equals-oneshot");
    RUN("hash/blake2b/keyed");
    RUN("hash/digest/unkeyed-outputs-are-plain-and-keyed-stay-locked");
    RUN("hash/sha256/known-vector");
    RUN("hash/sha256/deterministic");
    RUN("hash/sha512/known-vector");
    RUN("hash/argon2id/basic-kdf");
    RUN("hash/argon2id/deterministic");
    RUN("hash/argon2id/different-passwords");
    RUN("hash/hmac-sha512/basic");
    RUN("hash/hmac-sha512/key-dependent");
#ifdef CIPHERBIRD_HAS_BLAKE3
    RUN("hash/blake3/one-shot");
    RUN("hash/blake3/deterministic");
    RUN("hash/blake3/different-inputs");
    RUN("hash/blake3/known-vector");
    RUN("hash/blake3/extendable-output");
    RUN("hash/blake3/keyed-mac");
    RUN("hash/blake3/keyed-bad-key-length");
    RUN("hash/blake3/derive-key");
    RUN("hash/blake3/streaming-equals-oneshot");
    RUN("hash/blake3/streaming-keyed");
    RUN("hash/blake3/keyed-stream-refuses-plain-finalize");
#endif
    RUN("hash/hmac-sha256/basic");
    RUN("hash/hmac-sha256/verify");
    RUN("hkdf/extract-expand-basic");
    RUN("hkdf/deterministic");
    RUN("hkdf/different-info-different-output");
    RUN("hkdf/empty-salt-works");
    RUN("hkdf/long-output");
    RUN("hkdf/too-long-output-fails");
    RUN("hkdf/rfc5869-test-vector-1");
}
