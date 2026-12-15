/*
 * Media entropy: keys from photographs, video and audio, the health
 * assessment and the live entropy source.
 */
#include "internal.hpp"

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
#include <cipherbird/media_entropy.hpp>
#include <cipherbird/entropy_live.hpp>
#include "handles.hpp"
#include "vault_helpers.hpp"

#ifdef CIPHERBIRD_HAS_MEDIA_ENTROPY
struct cipherbird_live_entropy_s { crypto::entropy::LiveEntropy live; };
#endif

extern "C" {

#ifdef CIPHERBIRD_HAS_MEDIA_ENTROPY

CRYPTO_API CryptoStatus cipherbird_entropy_from_file(
    const char* path,
    CryptoEntropyHandle* out) try {
    CL_OUT(out);
    auto r = crypto::entropy::MediaEntropy::from_file(path);
    if (r.is_err()) return fail_from(r.error().message);
    *out = new cipherbird_entropy_s{std::move(r.value())};
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_entropy_from_file_deterministic(
    const char* path,
    CryptoEntropyHandle* out) try {
    CL_OUT(out);
    auto r = crypto::entropy::MediaEntropy::from_file_deterministic(path);
    if (r.is_err()) return fail_from(r.error().message);
    *out = new cipherbird_entropy_s{std::move(r.value())};
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_entropy_from_files(
    const char** paths, size_t count,
    CryptoEntropyHandle* out) try {
    CL_OUT(out);
    if (!paths && count) return fail(CIPHERBIRD_E_ARGUMENT, "invalid argument: paths is NULL");
    std::vector<std::filesystem::path> ps;
    for (size_t i = 0; i < count; ++i) {
        if (!paths[i]) return fail(CIPHERBIRD_E_ARGUMENT, "invalid argument: a path is NULL");
        ps.emplace_back(paths[i]);
    }
    auto r = crypto::entropy::MediaEntropy::from_files(ps);
    if (r.is_err()) return fail_from(r.error().message);
    *out = new cipherbird_entropy_s{std::move(r.value())};
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_entropy_from_files_deterministic(
    const char** paths, size_t count,
    CryptoEntropyHandle* out) try {
    CL_OUT(out);
    if (!paths && count) return fail(CIPHERBIRD_E_ARGUMENT, "invalid argument: paths is NULL");
    std::vector<std::filesystem::path> ps;
    for (size_t i = 0; i < count; ++i) {
        if (!paths[i]) return fail(CIPHERBIRD_E_ARGUMENT, "invalid argument: a path is NULL");
        ps.emplace_back(paths[i]);
    }
    auto r = crypto::entropy::MediaEntropy::from_files_deterministic(ps);
    if (r.is_err()) return fail_from(r.error().message);
    *out = new cipherbird_entropy_s{std::move(r.value())};
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_entropy_derive_all(CryptoEntropyHandle h, CryptoDerivedKeys* out) try {
    CL_OUT(out);
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "null handle");
    auto dk = h->me.derive_all();
    return put_all(out, dk.symmetric_key, dk.vault_master_key, dk.signing_seed,
                        dk.box_seed, dk.stream_key, dk.raw_entropy);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_entropy_symmetric_key(CryptoEntropyHandle h, CryptoBuffer* out) try {
    CL_OUT(out);
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "null handle");
    return put(out, h->me.symmetric_key());
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_entropy_raw(CryptoEntropyHandle h, CryptoBuffer* out) try {
    CL_OUT(out);
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "null handle");
    return put(out, h->me.raw());
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_entropy_boost(CryptoEntropyHandle h, CryptoBuffer* out) try {
    CL_OUT(out);
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "null handle");
    return put(out, h->me.entropy_boost());
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_entropy_info(CryptoEntropyHandle h, CryptoEntropyInfo* out) try {
    CL_OUT(out);
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "null handle");
    auto& info = h->me.info();
    *out = {
        dup_str(info.path),
        info.file_size,
        info.chunks_read,
        h->me.entropy_bits()
    };
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_entropy_asym_bundle(
    CryptoEntropyHandle h,
    CryptoAsymBundle* out) try {
    CL_OUT(out);
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "null handle");
    auto r = h->me.asym_bundle();
    if (r.is_err()) return fail_from(r.error().message);
    const auto& b = r.value();
    return put_all(out, b.box_public, b.box_secret, b.sign_public, b.sign_secret);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_entropy_refresh(CryptoEntropyHandle h) try {
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "null handle");
    h->me.refresh_system_entropy();
    return succeed();
} CL_STATUS

CRYPTO_API void cipherbird_entropy_free(CryptoEntropyHandle h) {
    delete h;
}

/* Entropy convenience functions */
#ifdef CIPHERBIRD_HAS_MEDIA_ENTROPY
CRYPTO_API CryptoStatus cipherbird_key_from_file(const char* path, CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::entropy::key_from_file(path);
    return put_result(out, r);
} CL_STATUS
#endif

#ifdef CIPHERBIRD_HAS_MEDIA_ENTROPY
CRYPTO_API CryptoStatus cipherbird_seal_from_file(
    const char* path, const char* plaintext, const char* aad,
    CryptoPacket* out) try {
    CL_OUT(out);
    auto r = crypto::entropy::seal_from_file(
        path, plaintext,
        aad ? std::string_view(aad) : std::string_view{});
    if (r.is_err()) return fail_from(r.error().message);
    const auto& pkt = r.value();
    return put_all(out, pkt.ciphertext, pkt.signature, pkt.kdf_salt);
} CL_STATUS
#endif

#ifdef CIPHERBIRD_HAS_MEDIA_ENTROPY
CRYPTO_API CryptoStatus cipherbird_open_from_file(
    const char* path, const CryptoPacket* packet, const char* aad,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!packet) return fail(CIPHERBIRD_E_ARGUMENT, "null packet");
    auto pkt = packet_to_cpp(packet);
    auto r = crypto::entropy::open_from_file(
        path, pkt,
        aad ? std::string_view(aad) : std::string_view{});
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_entropy_from_bytes(
    const uint8_t* media, size_t media_len, int deterministic,
    double min_bits_per_byte, int require_rct,
    CryptoEntropyHandle* out) try {
    CL_OUT(out);
    crypto::entropy::SourcePolicy policy{ min_bits_per_byte, require_rct != 0, false };
    auto bytes = sp(media, media_len);
    auto r = deterministic
        ? crypto::entropy::MediaEntropy::from_bytes_deterministic(bytes, policy)
        : crypto::entropy::MediaEntropy::from_bytes(bytes, policy);
    if (r.is_err()) return fail_from(r.error().message);
    *out = new cipherbird_entropy_s{std::move(r.value())};
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_key_from_bytes(const uint8_t* media, size_t media_len, CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::entropy::key_from_bytes(sp(media, media_len));
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_seal_with_bytes(
    const uint8_t* media, size_t media_len, const char* plaintext, const char* aad,
    CryptoPacket* out) try {
    CL_OUT(out);
    auto r = crypto::entropy::seal_with_bytes(
        sp(media, media_len), plaintext ? std::string_view(plaintext) : std::string_view{},
        aad ? std::string_view(aad) : std::string_view{});
    if (r.is_err()) return fail_from(r.error().message);
    const auto& pkt = r.value();
    return put_all(out, pkt.ciphertext, pkt.signature, pkt.kdf_salt);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_open_with_bytes(
    const uint8_t* media, size_t media_len, const CryptoPacket* packet, const char* aad,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!packet) return fail(CIPHERBIRD_E_ARGUMENT, "null packet");
    auto pkt = packet_to_cpp(packet);
    auto r = crypto::entropy::open_with_bytes(
        sp(media, media_len), pkt, aad ? std::string_view(aad) : std::string_view{});
    return put_result(out, r);
} CL_STATUS
#endif

#endif /* CIPHERBIRD_HAS_MEDIA_ENTROPY */

#ifdef CIPHERBIRD_HAS_MEDIA_ENTROPY
CRYPTO_API CryptoStatus cipherbird_entropy_from_file_with_policy(
    const char* path, int deterministic, double min_bits_per_byte, int require_rct,
    CryptoEntropyHandle* out) try {
    CL_OUT(out);
    crypto::entropy::SourcePolicy policy{ min_bits_per_byte, require_rct != 0, false };
    auto r = deterministic
        ? crypto::entropy::MediaEntropy::from_file_deterministic(path ? path : "", policy)
        : crypto::entropy::MediaEntropy::from_file(path ? path : "", policy);
    if (r.is_err()) return fail_from(r.error().message);
    *out = new cipherbird_entropy_s{std::move(r.value())};
    return succeed();
} CL_STATUS

namespace {
CryptoHealthReport2 health2_of(const crypto::entropy::HealthReport& v) {
    return CryptoHealthReport2{
        v.min_entropy_per_byte, v.mcv_bits_per_byte, v.markov_bits_per_byte, v.floor_bits_per_byte,
        static_cast<uint64_t>(v.sample_bytes), static_cast<uint64_t>(v.longest_run),
        static_cast<uint64_t>(v.rct_cutoff), static_cast<uint64_t>(v.max_window_count),
        static_cast<uint64_t>(v.apt_cutoff), static_cast<uint64_t>(v.apt_window),
        v.rct_passed ? 1 : 0, v.apt_passed ? 1 : 0, dup_str(v.explain()) };
}
} /* namespace */

CRYPTO_API CryptoStatus cipherbird_entropy_assess_file_health_v2(
    const char* path, size_t max_bytes, double floor_bits_per_byte,
    CryptoHealthReport2* out) try {
    CL_OUT(out);
    auto r = crypto::entropy::MediaEntropy::assess_file_health(
        path ? path : "", max_bytes ? max_bytes : (1u << 20), floor_bits_per_byte);
    if (r.is_err()) return fail_from(r.error().message);
    *out = health2_of(r.value());
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_entropy_assess_health_bytes(
    const uint8_t* media, size_t media_len, size_t max_bytes, double floor_bits_per_byte,
    CryptoHealthReport2* out) try {
    CL_OUT(out);
    auto r = crypto::entropy::MediaEntropy::assess_bytes_health(
        sp(media, media_len), max_bytes ? max_bytes : (1u << 20), floor_bits_per_byte);
    if (r.is_err()) return fail_from(r.error().message);
    *out = health2_of(r.value());
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_live_entropy_new(
    double min_bits_per_byte, int require_rct, double min_credited_bits,
    CryptoLiveEntropyHandle* out) try {
    CL_OUT(out);
    crypto::entropy::SourcePolicy policy{ min_bits_per_byte, require_rct != 0, false };
    *out = new cipherbird_live_entropy_s{
        crypto::entropy::LiveEntropy(policy, min_credited_bits > 0 ? min_credited_bits : 256.0) };
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_live_entropy_feed(
    CryptoLiveEntropyHandle h, const uint8_t* data, size_t len, uint8_t source_id,
    CryptoLiveFeedReport* out) try {
    CL_OUT(out);
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "LiveEntropy: null handle");
    auto r = h->live.feed(sp(data, len), source_id);
    char* reason = r.reason.empty() ? nullptr : dup_str(r.reason);
    *out = CryptoLiveFeedReport{
        r.accepted ? 1 : 0, r.credited_bits, r.credited_bits_total, r.ready ? 1 : 0,
        r.health.min_entropy_per_byte, static_cast<uint64_t>(r.health.longest_run),
        static_cast<uint64_t>(r.health.rct_cutoff), r.health.rct_passed ? 1 : 0,
        r.health.apt_passed ? 1 : 0, reason };
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_live_entropy_generate(
    CryptoLiveEntropyHandle h, size_t num_bytes,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "LiveEntropy: null handle");
    auto r = h->live.generate(num_bytes);
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_live_entropy_status(CryptoLiveEntropyHandle h, CryptoLiveStatus* out) try {
    CL_OUT(out);
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "LiveEntropy: null handle");
    auto s = h->live.status();
    char* reason = s.last_reason.empty() ? nullptr : dup_str(s.last_reason);
    *out = CryptoLiveStatus{
        s.chunks_fed, s.chunks_accepted, s.chunks_rejected, s.bytes_fed, s.reseeds,
        s.credited_bits_total, s.credited_bits_since_reseed, s.min_credited_bits, s.ready ? 1 : 0,
        s.last_health.min_entropy_per_byte, static_cast<uint64_t>(s.last_health.longest_run),
        static_cast<uint64_t>(s.last_health.rct_cutoff), reason };
    return succeed();
} CL_STATUS

CRYPTO_API void cipherbird_live_entropy_free(CryptoLiveEntropyHandle h) {
    delete h;
}
#endif

}
#endif
