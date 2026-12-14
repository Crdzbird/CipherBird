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
struct LiveImpl      { crypto::entropy::LiveEntropy live; };
#endif

extern "C" {

#ifdef CIPHERBIRD_HAS_MEDIA_ENTROPY

CRYPTO_API CryptoEntropyHandle cipherbird_entropy_from_file(
    const char* path, char** out_error) try
{
    auto r = crypto::entropy::MediaEntropy::from_file(path);
    if (r.is_err()) {
        if (out_error) *out_error = dup_str(r.error().message);
        return nullptr;
    }
    auto* h = new EntropyImpl{std::move(r.value())};
    if (out_error) *out_error = nullptr;
    return static_cast<CryptoEntropyHandle>(h);
} catch (...) { if (out_error) *out_error = dup_err_cstr("internal error"); return nullptr; }

CRYPTO_API CryptoEntropyHandle cipherbird_entropy_from_file_deterministic(
    const char* path, char** out_error) try
{
    auto r = crypto::entropy::MediaEntropy::from_file_deterministic(path);
    if (r.is_err()) {
        if (out_error) *out_error = dup_str(r.error().message);
        return nullptr;
    }
    auto* h = new EntropyImpl{std::move(r.value())};
    if (out_error) *out_error = nullptr;
    return static_cast<CryptoEntropyHandle>(h);
} catch (...) { if (out_error) *out_error = dup_err_cstr("internal error"); return nullptr; }

CRYPTO_API CryptoEntropyHandle cipherbird_entropy_from_files(
    const char** paths, size_t count, char** out_error) try
{
    std::vector<std::filesystem::path> ps;
    for (size_t i = 0; i < count; ++i) ps.emplace_back(paths[i]);
    auto r = crypto::entropy::MediaEntropy::from_files(ps);
    if (r.is_err()) {
        if (out_error) *out_error = dup_str(r.error().message);
        return nullptr;
    }
    auto* h = new EntropyImpl{std::move(r.value())};
    if (out_error) *out_error = nullptr;
    return static_cast<CryptoEntropyHandle>(h);
} catch (...) { if (out_error) *out_error = dup_err_cstr("internal error"); return nullptr; }

CRYPTO_API CryptoEntropyHandle cipherbird_entropy_from_files_deterministic(
    const char** paths, size_t count, char** out_error) try
{
    std::vector<std::filesystem::path> ps;
    for (size_t i = 0; i < count; ++i) ps.emplace_back(paths[i]);
    auto r = crypto::entropy::MediaEntropy::from_files_deterministic(ps);
    if (r.is_err()) {
        if (out_error) *out_error = dup_str(r.error().message);
        return nullptr;
    }
    auto* h = new EntropyImpl{std::move(r.value())};
    if (out_error) *out_error = nullptr;
    return static_cast<CryptoEntropyHandle>(h);
} catch (...) { if (out_error) *out_error = dup_err_cstr("internal error"); return nullptr; }

CRYPTO_API CryptoDerivedKeys cipherbird_entropy_derive_all(CryptoEntropyHandle h) try {
    if (!h) return {};
    auto* impl = static_cast<EntropyImpl*>(h);
    auto dk = impl->me.derive_all();
    return to_cbuf_all<CryptoDerivedKeys>(dk.symmetric_key, dk.vault_master_key, dk.signing_seed,
                                          dk.box_seed, dk.stream_key, dk.raw_entropy);
} CL_FAIL_DERIVED

CRYPTO_API CryptoBufferResult cipherbird_entropy_symmetric_key(CryptoEntropyHandle h) try {
    if (!h) return err_buf("null handle");
    auto* impl = static_cast<EntropyImpl*>(h);
    return ok_buf(impl->me.symmetric_key());
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_entropy_raw(CryptoEntropyHandle h) try {
    if (!h) return err_buf("null handle");
    auto* impl = static_cast<EntropyImpl*>(h);
    return ok_buf(impl->me.raw());
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_entropy_boost(CryptoEntropyHandle h) try {
    if (!h) return err_buf("null handle");
    auto* impl = static_cast<EntropyImpl*>(h);
    return ok_buf(impl->me.entropy_boost());
} CL_FAIL_BUFRES

CRYPTO_API CryptoEntropyInfo cipherbird_entropy_info(CryptoEntropyHandle h) try {
    if (!h) return {nullptr, 0, 0, 0.0};
    auto* impl = static_cast<EntropyImpl*>(h);
    auto& info = impl->me.info();
    return {
        dup_str(info.path),
        info.file_size,
        info.chunks_read,
        impl->me.entropy_bits()
    };
} CL_FAIL_INFO

CRYPTO_API CryptoAsymBundle cipherbird_entropy_asym_bundle(
    CryptoEntropyHandle h, char** out_error) try
{
    if (!h) {
        if (out_error) *out_error = dup_str("null handle");
        return {};
    }
    auto* impl = static_cast<EntropyImpl*>(h);
    auto r = impl->me.asym_bundle();
    if (r.is_err()) {
        if (out_error) *out_error = dup_str(r.error().message);
        return {};
    }
    if (out_error) *out_error = nullptr;
    const auto& b = r.value();
    return to_cbuf_all<CryptoAsymBundle>(b.box_public, b.box_secret, b.sign_public, b.sign_secret);
} CL_FAIL_BUNDLE

CRYPTO_API void cipherbird_entropy_refresh(CryptoEntropyHandle h) try {
    if (!h) return;
    auto* impl = static_cast<EntropyImpl*>(h);
    impl->me.refresh_system_entropy();
} CL_FAIL_VOID

CRYPTO_API void cipherbird_entropy_free(CryptoEntropyHandle h) {
    delete static_cast<EntropyImpl*>(h);
}

/* ─── Entropy convenience functions ───────────────────────────────────────── */

#ifdef CIPHERBIRD_HAS_MEDIA_ENTROPY
CRYPTO_API CryptoBufferResult cipherbird_key_from_file(const char* path) try {
    auto r = crypto::entropy::key_from_file(path);
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
} CL_FAIL_BUFRES
#endif

#ifdef CIPHERBIRD_HAS_MEDIA_ENTROPY
CRYPTO_API CryptoPacket cipherbird_seal_from_file(
    const char* path, const char* plaintext, const char* aad, char** out_error) try
{
    auto r = crypto::entropy::seal_from_file(
        path, plaintext,
        aad ? std::string_view(aad) : std::string_view{});
    if (r.is_err()) {
        if (out_error) *out_error = dup_str(r.error().message);
        return {{}, {}, {}};
    }
    if (out_error) *out_error = nullptr;
    return packet_from_cpp(r.value());
} CL_FAIL_PKT
#endif

#ifdef CIPHERBIRD_HAS_MEDIA_ENTROPY
CRYPTO_API CryptoBufferResult cipherbird_open_from_file(
    const char* path, const CryptoPacket* packet, const char* aad) try
{
    if (!packet) return err_buf("null packet");
    auto pkt = packet_to_cpp(packet);
    auto r = crypto::entropy::open_from_file(
        path, pkt,
        aad ? std::string_view(aad) : std::string_view{});
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
} CL_FAIL_BUFRES

CRYPTO_API CryptoEntropyHandle cipherbird_entropy_from_bytes(
    const uint8_t* media, size_t media_len, int deterministic,
    double min_bits_per_byte, int require_rct, char** out_error) try
{
    if (out_error) *out_error = nullptr;
    crypto::entropy::SourcePolicy policy{ min_bits_per_byte, require_rct != 0, false };
    auto bytes = sp(media, media_len);
    auto r = deterministic
        ? crypto::entropy::MediaEntropy::from_bytes_deterministic(bytes, policy)
        : crypto::entropy::MediaEntropy::from_bytes(bytes, policy);
    if (r.is_err()) { if (out_error) *out_error = dup_str(r.error().message); return nullptr; }
    return static_cast<CryptoEntropyHandle>(new EntropyImpl{std::move(r.value())});
} CL_FAIL_HANDLE

CRYPTO_API CryptoBufferResult cipherbird_key_from_bytes(const uint8_t* media, size_t media_len) try {
    auto r = crypto::entropy::key_from_bytes(sp(media, media_len));
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
} CL_FAIL_BUFRES

CRYPTO_API CryptoPacket cipherbird_seal_with_bytes(
    const uint8_t* media, size_t media_len, const char* plaintext, const char* aad,
    char** out_error) try
{
    if (out_error) *out_error = nullptr;
    auto r = crypto::entropy::seal_with_bytes(
        sp(media, media_len), plaintext ? std::string_view(plaintext) : std::string_view{},
        aad ? std::string_view(aad) : std::string_view{});
    if (r.is_err()) {
        if (out_error) *out_error = dup_str(r.error().message);
        return {{}, {}, {}};
    }
    return packet_from_cpp(r.value());
} CL_FAIL_PKT

CRYPTO_API CryptoBufferResult cipherbird_open_with_bytes(
    const uint8_t* media, size_t media_len, const CryptoPacket* packet, const char* aad) try
{
    if (!packet) return err_buf("null packet");
    auto pkt = packet_to_cpp(packet);
    auto r = crypto::entropy::open_with_bytes(
        sp(media, media_len), pkt, aad ? std::string_view(aad) : std::string_view{});
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
} CL_FAIL_BUFRES
#endif

#endif // CIPHERBIRD_HAS_MEDIA_ENTROPY

#ifdef CIPHERBIRD_HAS_MEDIA_ENTROPY
CRYPTO_API CryptoEntropyHandle cipherbird_entropy_from_file_with_policy(
    const char* path, int deterministic, double min_bits_per_byte, int require_rct, char** out_error) try {
    if (out_error) *out_error = nullptr;
    crypto::entropy::SourcePolicy policy{ min_bits_per_byte, require_rct != 0, false };
    auto r = deterministic
        ? crypto::entropy::MediaEntropy::from_file_deterministic(path ? path : "", policy)
        : crypto::entropy::MediaEntropy::from_file(path ? path : "", policy);
    if (r.is_err()) { if (out_error) *out_error = dup_str(r.error().message); return nullptr; }
    return static_cast<CryptoEntropyHandle>(new EntropyImpl{std::move(r.value())});
} CL_FAIL_PTR

namespace {
CryptoHealthReport2 health2_of(const crypto::entropy::HealthReport& v) {
    return CryptoHealthReport2{
        v.min_entropy_per_byte, v.mcv_bits_per_byte, v.markov_bits_per_byte, v.floor_bits_per_byte,
        static_cast<uint64_t>(v.sample_bytes), static_cast<uint64_t>(v.longest_run),
        static_cast<uint64_t>(v.rct_cutoff), static_cast<uint64_t>(v.max_window_count),
        static_cast<uint64_t>(v.apt_cutoff), static_cast<uint64_t>(v.apt_window),
        v.rct_passed ? 1 : 0, v.apt_passed ? 1 : 0, dup_str(v.explain()), nullptr };
}
CryptoHealthReport2 health2_error(const char* msg) {
    return CryptoHealthReport2{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, nullptr, dup_err_cstr(msg) };
}
CryptoLiveFeedReport feed_error(const char* msg) {
    return CryptoLiveFeedReport{ 0, 0, 0, 0, 0, 0, 0, 0, 0, nullptr, dup_err_cstr(msg) };
}
CryptoLiveStatus status_error(const char* msg) {
    return CryptoLiveStatus{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, nullptr, dup_err_cstr(msg) };
}
} // namespace

CRYPTO_API CryptoHealthReport2 cipherbird_entropy_assess_file_health_v2(
    const char* path, size_t max_bytes, double floor_bits_per_byte) try
{
    auto r = crypto::entropy::MediaEntropy::assess_file_health(
        path ? path : "", max_bytes ? max_bytes : (1u << 20), floor_bits_per_byte);
    if (r.is_err()) return health2_error(r.error().message.c_str());
    return health2_of(r.value());
} catch (...) {
    return health2_error("internal error");
}

CRYPTO_API CryptoHealthReport2 cipherbird_entropy_assess_health_bytes(
    const uint8_t* media, size_t media_len, size_t max_bytes, double floor_bits_per_byte) try
{
    auto r = crypto::entropy::MediaEntropy::assess_bytes_health(
        sp(media, media_len), max_bytes ? max_bytes : (1u << 20), floor_bits_per_byte);
    if (r.is_err()) return health2_error(r.error().message.c_str());
    return health2_of(r.value());
} catch (const std::bad_alloc&) {
    return health2_error("out of memory");
} catch (const std::invalid_argument& e) {
    return health2_error(e.what());
} catch (...) {
    return health2_error("internal error");
}

CRYPTO_API CryptoLiveEntropyHandle cipherbird_live_entropy_new(
    double min_bits_per_byte, int require_rct, double min_credited_bits, char** out_error) try
{
    if (out_error) *out_error = nullptr;
    crypto::entropy::SourcePolicy policy{ min_bits_per_byte, require_rct != 0, false };
    return static_cast<CryptoLiveEntropyHandle>(new LiveImpl{
        crypto::entropy::LiveEntropy(policy, min_credited_bits > 0 ? min_credited_bits : 256.0) });
} catch (...) {
    if (out_error) *out_error = dup_err_cstr("internal error");
    return nullptr;
}

CRYPTO_API CryptoLiveFeedReport cipherbird_live_entropy_feed(
    CryptoLiveEntropyHandle h, const uint8_t* data, size_t len, uint8_t source_id) try
{
    if (!h) return feed_error("LiveEntropy: null handle");
    auto r = static_cast<LiveImpl*>(h)->live.feed(sp(data, len), source_id);
    return CryptoLiveFeedReport{
        r.accepted ? 1 : 0, r.credited_bits, r.credited_bits_total, r.ready ? 1 : 0,
        r.health.min_entropy_per_byte, static_cast<uint64_t>(r.health.longest_run),
        static_cast<uint64_t>(r.health.rct_cutoff), r.health.rct_passed ? 1 : 0,
        r.health.apt_passed ? 1 : 0, r.reason.empty() ? nullptr : dup_str(r.reason), nullptr };
} catch (...) {
    return feed_error("internal error");
}

CRYPTO_API CryptoBufferResult cipherbird_live_entropy_generate(
    CryptoLiveEntropyHandle h, size_t num_bytes) try
{
    if (!h) return err_buf("LiveEntropy: null handle");
    auto r = static_cast<LiveImpl*>(h)->live.generate(num_bytes);
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
} CL_FAIL_BUFRES

CRYPTO_API CryptoLiveStatus cipherbird_live_entropy_status(CryptoLiveEntropyHandle h) try {
    if (!h) return status_error("LiveEntropy: null handle");
    auto s = static_cast<LiveImpl*>(h)->live.status();
    return CryptoLiveStatus{
        s.chunks_fed, s.chunks_accepted, s.chunks_rejected, s.bytes_fed, s.reseeds,
        s.credited_bits_total, s.credited_bits_since_reseed, s.min_credited_bits, s.ready ? 1 : 0,
        s.last_health.min_entropy_per_byte, static_cast<uint64_t>(s.last_health.longest_run),
        static_cast<uint64_t>(s.last_health.rct_cutoff),
        s.last_reason.empty() ? nullptr : dup_str(s.last_reason), nullptr };
} catch (...) {
    return status_error("internal error");
}

CRYPTO_API void cipherbird_live_entropy_free(CryptoLiveEntropyHandle h) {
    delete static_cast<LiveImpl*>(h);
}
#endif

}
#endif
