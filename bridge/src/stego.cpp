/*
 * Steganography and the media seals built on it.
 */
#include "internal.hpp"

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
#include <cipherbird/steganography.hpp>
#include <cipherbird/stego_analysis.hpp>
#include <cipherbird/stego_media_generator.hpp>
#include <cipherbird/physical_seal.hpp>
#include <cipherbird/oprf_image_seal.hpp>
#include <cipherbird/hpke_stego_seal.hpp>

extern "C" {

#ifdef CIPHERBIRD_HAS_STEGO

CRYPTO_API CryptoResult cipherbird_stego_embed(
    const char* cover_path,
    const uint8_t* payload, size_t payload_len,
    const char* output_path) try
{
    auto r = crypto::stego::StegoEngine::embed(cover_path, sp(payload, payload_len), output_path);
    if (r.is_err()) return { 0, dup_str(r.error().message) };
    return { 1, nullptr };
} CL_FAIL_RESULT

CRYPTO_API CryptoBufferResult cipherbird_stego_extract(const char* stego_path) try {
    auto r = crypto::stego::StegoEngine::extract(stego_path);
    if (r.is_err()) return err_buf(r.error().message);
    return { to_cbuf(std::span<const uint8_t>(r.value())), nullptr };
} CL_FAIL_BUFRES

CRYPTO_API size_t cipherbird_stego_capacity(const char* cover_path) try {
    auto r = crypto::stego::StegoEngine::capacity(cover_path);
    if (r.is_err()) return 0;
    return r.value().max_payload_bytes;
} CL_FAIL_SIZE

// ── Keyed steganography ──────────────────────────────────────────────────────
CRYPTO_API CryptoResult cipherbird_stego_embed_keyed(
    const char* cover_path,
    const uint8_t* payload, size_t payload_len,
    const char* output_path,
    const uint8_t* key, size_t key_len) try
{
    crypto::stego::StegoParams p;
    if (key && key_len) p.key.assign(key, key + key_len);
    auto r = crypto::stego::StegoEngine::embed(cover_path, sp(payload, payload_len), output_path, p);
    if (r.is_err()) return { 0, dup_str(r.error().message) };
    return { 1, nullptr };
} CL_FAIL_RESULT

CRYPTO_API CryptoBufferResult cipherbird_stego_extract_keyed(
    const char* stego_path,
    const uint8_t* key, size_t key_len) try
{
    crypto::stego::StegoParams p;
    if (key && key_len) p.key.assign(key, key + key_len);
    auto r = crypto::stego::StegoEngine::extract(stego_path, p);
    if (r.is_err()) return err_buf(r.error().message);
    return { to_cbuf(std::span<const uint8_t>(r.value())), nullptr };
} CL_FAIL_BUFRES

// ── Always-encrypt stego (AEAD-then-hide) ────────────────────────────────────
CRYPTO_API CryptoResult cipherbird_stego_embed_encrypted(
    const char* cover_path,
    const uint8_t* plaintext, size_t pt_len,
    const char* output_path,
    const uint8_t* master_key, size_t key_len) try
{
    auto r = crypto::stego::StegoEngine::embed_encrypted(
        cover_path, sp(plaintext, pt_len), output_path, sp(master_key, key_len));
    if (r.is_err()) return { 0, dup_str(r.error().message) };
    return { 1, nullptr };
} CL_FAIL_RESULT

CRYPTO_API CryptoBufferResult cipherbird_stego_extract_decrypt(
    const char* stego_path,
    const uint8_t* master_key, size_t key_len) try
{
    auto r = crypto::stego::StegoEngine::extract_decrypt(stego_path, sp(master_key, key_len));
    if (r.is_err()) return err_buf(r.error().message);
    return { to_cbuf(std::span<const uint8_t>(r.value())), nullptr };
} CL_FAIL_BUFRES

// ── PhysicalSeal — two-factor media-entropy seal ─────────────────────────────
CRYPTO_API CryptoResult cipherbird_physical_seal(
    const char* key_media_path,
    const uint8_t* plaintext, size_t pt_len,
    const uint8_t* aad, size_t aad_len,
    const char* cover_path,
    const char* output_path) try
{
    auto r = crypto::PhysicalSeal::seal(
        key_media_path, sp(plaintext, pt_len),
        aad ? sp(aad, aad_len) : std::span<const uint8_t>{},
        cover_path, output_path);
    if (r.is_err()) return { 0, dup_str(r.error().message) };
    return { 1, nullptr };
} CL_FAIL_RESULT

CRYPTO_API CryptoBufferResult cipherbird_physical_open(
    const char* key_media_path,
    const uint8_t* aad, size_t aad_len,
    const char* stego_path) try
{
    auto r = crypto::PhysicalSeal::open(
        key_media_path,
        aad ? sp(aad, aad_len) : std::span<const uint8_t>{},
        stego_path);
    if (r.is_err()) return err_buf(r.error().message);
    return { to_cbuf(std::span<const uint8_t>(r.value())), nullptr };
} CL_FAIL_BUFRES

// ── Forward error correction ─────────────────────────────────────────────────
CRYPTO_API CryptoBufferResult cipherbird_fec_encode(
    const uint8_t* data, size_t len, int scheme) try
{
    if (scheme < 0 || scheme > 3) return err_buf("FEC: invalid scheme (0-3)");
    auto enc = crypto::stego::fec::encode(
        sp(data, len), static_cast<crypto::stego::fec::Scheme>(scheme));
    return { to_cbuf(std::span<const uint8_t>(enc)), nullptr };
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_fec_decode(
    const uint8_t* data, size_t len, int scheme, size_t original_len) try
{
    if (scheme < 0 || scheme > 3) return err_buf("FEC: invalid scheme (0-3)");
    auto r = crypto::stego::fec::decode(
        sp(data, len), static_cast<crypto::stego::fec::Scheme>(scheme), original_len);
    if (r.is_err()) return err_buf(r.error().message);
    return { to_cbuf(std::span<const uint8_t>(r.value())), nullptr };
} CL_FAIL_BUFRES

// ── Carrier analysis ─────────────────────────────────────────────────────────
namespace {

CryptoFileInspection inspection_out(const crypto::Result<crypto::stego::FileInspection>& r) {
    if (r.is_err())
        return CryptoFileInspection{ 0, 0xFF, 0, 0, 0, 0, nullptr, dup_str(r.error().message) };
    const auto& v = r.value();
    return CryptoFileInspection{
        v.parses ? 1 : 0,
        static_cast<uint8_t>(v.format),
        v.ext_matches ? 1 : 0,
        static_cast<uint64_t>(v.width),
        static_cast<uint64_t>(v.height),
        static_cast<uint64_t>(v.file_size),
        dup_str(v.detail),
        nullptr };
}

CryptoHiddenDataReport hidden_out(const crypto::Result<crypto::stego::HiddenDataReport>& r) {
    if (r.is_err())
        return CryptoHiddenDataReport{ 0, 0.0, 0.0, 0, nullptr, dup_str(r.error().message) };
    const auto& v = r.value();
    return CryptoHiddenDataReport{
        v.cipherbird_payload ? 1 : 0,
        v.lsb_chi_square,
        v.lsb_embedding_likelihood,
        static_cast<uint64_t>(v.samples_analysed),
        dup_str(v.note),
        nullptr };
}

}

CRYPTO_API CryptoFileInspection cipherbird_stego_inspect(const char* path) try {
    return inspection_out(crypto::stego::StegoAnalyzer::inspect(path ? path : ""));
} catch (...) {
    return CryptoFileInspection{ 0, 0xFF, 0, 0, 0, 0, nullptr, dup_err_cstr("internal error") };
}

CRYPTO_API CryptoBufferResult cipherbird_stego_content_digest(const char* path) try {
    auto r = crypto::stego::StegoAnalyzer::content_digest(path ? path : "");
    if (r.is_err()) return err_buf(r.error().message);
    return { to_cbuf(std::span<const uint8_t>(r.value().data(), r.value().size())), nullptr };
} CL_FAIL_BUFRES

CRYPTO_API CryptoHiddenDataReport cipherbird_stego_detect_hidden(const char* path) try {
    return hidden_out(crypto::stego::StegoAnalyzer::detect_hidden(path ? path : ""));
} catch (...) {
    return CryptoHiddenDataReport{ 0, 0.0, 0.0, 0, nullptr, dup_err_cstr("internal error") };
}

namespace {

using crypto::detail::MediaIn;
using crypto::detail::MediaOut;
using crypto::stego::MediaFormat;

bool known_format(uint8_t format) {
    return format <= static_cast<uint8_t>(MediaFormat::MP4_VIDEO);
}

MediaIn media_in(const uint8_t* media, size_t len) {
    return MediaIn::of(sp(media, len));
}

CryptoBufferResult carrier_out(const crypto::Result<void>& r, const crypto::Bytes& carrier) {
    if (r.is_err()) return err_buf(r.error().message);
    return { to_cbuf(std::span<const uint8_t>(carrier)), nullptr };
}

CryptoBufferResult bytes_out(const crypto::Result<crypto::Bytes>& r) {
    if (r.is_err()) return err_buf(r.error().message);
    return { to_cbuf(std::span<const uint8_t>(r.value())), nullptr };
}

constexpr const char* kUnknownFormat = "stego: unknown media format";

}

CRYPTO_API CryptoBufferResult cipherbird_stego_embed_bytes(
    const uint8_t* cover, size_t cover_len, uint8_t format,
    const uint8_t* payload, size_t payload_len) try
{
    if (!known_format(format)) return err_buf(kUnknownFormat);
    crypto::Bytes carrier;
    auto r = crypto::stego::StegoEngine::embed(media_in(cover, cover_len), MediaFormat(format),
                                               sp(payload, payload_len), MediaOut::into(carrier));
    return carrier_out(r, carrier);
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_stego_extract_bytes(
    const uint8_t* stego, size_t stego_len, uint8_t format) try
{
    if (!known_format(format)) return err_buf(kUnknownFormat);
    return bytes_out(crypto::stego::StegoEngine::extract(media_in(stego, stego_len), MediaFormat(format)));
} CL_FAIL_BUFRES

CRYPTO_API size_t cipherbird_stego_capacity_bytes(
    const uint8_t* cover, size_t cover_len, uint8_t format) try
{
    if (!known_format(format)) return 0;
    auto r = crypto::stego::StegoEngine::capacity(media_in(cover, cover_len), MediaFormat(format));
    if (r.is_err()) return 0;
    return r.value().max_payload_bytes;
} CL_FAIL_SIZE

CRYPTO_API CryptoBufferResult cipherbird_stego_embed_keyed_bytes(
    const uint8_t* cover, size_t cover_len, uint8_t format,
    const uint8_t* payload, size_t payload_len,
    const uint8_t* key, size_t key_len) try
{
    if (!known_format(format)) return err_buf(kUnknownFormat);
    crypto::stego::StegoParams p;
    const auto k = sp(key, key_len);
    p.key.assign(k.begin(), k.end());
    crypto::Bytes carrier;
    auto r = crypto::stego::StegoEngine::embed(media_in(cover, cover_len), MediaFormat(format),
                                               sp(payload, payload_len), MediaOut::into(carrier), p);
    sodium_memzero(p.key.data(), p.key.size());
    return carrier_out(r, carrier);
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_stego_extract_keyed_bytes(
    const uint8_t* stego, size_t stego_len, uint8_t format,
    const uint8_t* key, size_t key_len) try
{
    if (!known_format(format)) return err_buf(kUnknownFormat);
    crypto::stego::StegoParams p;
    const auto k = sp(key, key_len);
    p.key.assign(k.begin(), k.end());
    auto r = crypto::stego::StegoEngine::extract(media_in(stego, stego_len), MediaFormat(format), p);
    sodium_memzero(p.key.data(), p.key.size());
    return bytes_out(r);
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_stego_embed_encrypted_bytes(
    const uint8_t* cover, size_t cover_len, uint8_t format,
    const uint8_t* plaintext, size_t pt_len,
    const uint8_t* master_key, size_t key_len) try
{
    if (!known_format(format)) return err_buf(kUnknownFormat);
    crypto::Bytes carrier;
    auto r = crypto::stego::StegoEngine::embed_encrypted(
        media_in(cover, cover_len), MediaFormat(format), sp(plaintext, pt_len),
        MediaOut::into(carrier), sp(master_key, key_len));
    return carrier_out(r, carrier);
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_stego_extract_decrypt_bytes(
    const uint8_t* stego, size_t stego_len, uint8_t format,
    const uint8_t* master_key, size_t key_len) try
{
    if (!known_format(format)) return err_buf(kUnknownFormat);
    auto r = crypto::stego::StegoEngine::extract_decrypt(
        media_in(stego, stego_len), MediaFormat(format), sp(master_key, key_len));
    if (r.is_err()) return err_buf(r.error().message);
    auto out = CryptoBufferResult{ to_cbuf(std::span<const uint8_t>(r.value())), nullptr };
    sodium_memzero(r.value().data(), r.value().size());
    return out;
} CL_FAIL_BUFRES

CRYPTO_API CryptoFileInspection cipherbird_stego_inspect_bytes(
    const uint8_t* media, size_t media_len, uint8_t format) try
{
    if (!known_format(format))
        return CryptoFileInspection{ 0, 0xFF, 0, 0, 0, 0, nullptr, dup_err_cstr(kUnknownFormat) };
    return inspection_out(crypto::stego::StegoAnalyzer::inspect(
        media_in(media, media_len), MediaFormat(format)));
} catch (const std::invalid_argument& e) {
    return CryptoFileInspection{ 0, 0xFF, 0, 0, 0, 0, nullptr, dup_err_cstr(e.what()) };
} catch (...) {
    return CryptoFileInspection{ 0, 0xFF, 0, 0, 0, 0, nullptr, dup_err_cstr("internal error") };
}

CRYPTO_API CryptoBufferResult cipherbird_stego_content_digest_bytes(
    const uint8_t* media, size_t media_len) try
{
    auto r = crypto::stego::StegoAnalyzer::content_digest(media_in(media, media_len));
    if (r.is_err()) return err_buf(r.error().message);
    return { to_cbuf(std::span<const uint8_t>(r.value().data(), r.value().size())), nullptr };
} CL_FAIL_BUFRES

CRYPTO_API CryptoHiddenDataReport cipherbird_stego_detect_hidden_bytes(
    const uint8_t* media, size_t media_len, uint8_t format) try
{
    if (!known_format(format))
        return CryptoHiddenDataReport{ 0, 0.0, 0.0, 0, nullptr, dup_err_cstr(kUnknownFormat) };
    return hidden_out(crypto::stego::StegoAnalyzer::detect_hidden(
        media_in(media, media_len), MediaFormat(format)));
} catch (const std::invalid_argument& e) {
    return CryptoHiddenDataReport{ 0, 0.0, 0.0, 0, nullptr, dup_err_cstr(e.what()) };
} catch (...) {
    return CryptoHiddenDataReport{ 0, 0.0, 0.0, 0, nullptr, dup_err_cstr("internal error") };
}

CRYPTO_API CryptoHealthReport cipherbird_entropy_assess_file_health(
    const char* path, size_t max_bytes) try
{
    auto r = crypto::entropy::MediaEntropy::assess_file_health(
        path ? path : "", max_bytes ? max_bytes : (1u << 20));
    if (r.is_err())
        return CryptoHealthReport{ 0.0, 0, 0, 0, 0, dup_str(r.error().message) };
    const auto& v = r.value();
    return CryptoHealthReport{
        v.min_entropy_per_byte,
        static_cast<uint64_t>(v.longest_run),
        static_cast<uint64_t>(v.max_window_count),
        v.rct_passed ? 1 : 0,
        v.apt_passed ? 1 : 0,
        nullptr };
} catch (...) {
    return CryptoHealthReport{ 0.0, 0, 0, 0, 0, dup_err_cstr("internal error") };
}

// ── ImageFactorSeal (C2) ─────────────────────────────────────────────────────
CRYPTO_API CryptoResult cipherbird_image_factor_seal(
    const uint8_t* oprf_seed, size_t seed_len, const char* ref_img,
    const uint8_t* pt, size_t pt_len, const uint8_t* aad, size_t aad_len,
    const char* cover, const char* out) try
{
    auto r = crypto::ImageFactorSeal::seal(
        sp(oprf_seed, seed_len), ref_img ? ref_img : "",
        sp(pt, pt_len), aad ? sp(aad, aad_len) : std::span<const uint8_t>{},
        cover ? cover : "", out ? out : "");
    if (r.is_err()) return { 0, dup_str(r.error().message) };
    return { 1, nullptr };
} CL_FAIL_RESULT

CRYPTO_API CryptoBufferResult cipherbird_image_factor_open(
    const uint8_t* oprf_seed, size_t seed_len, const char* ref_img,
    const uint8_t* aad, size_t aad_len, const char* stego) try
{
    auto r = crypto::ImageFactorSeal::open(
        sp(oprf_seed, seed_len), ref_img ? ref_img : "",
        aad ? sp(aad, aad_len) : std::span<const uint8_t>{}, stego ? stego : "");
    if (r.is_err()) return err_buf(r.error().message);
    return { to_cbuf(std::span<const uint8_t>(r.value())), nullptr };
} CL_FAIL_BUFRES

// ── HpkeStegoSeal (C3) ───────────────────────────────────────────────────────
CRYPTO_API CryptoBufferResult cipherbird_hpke_stego_seal(
    const uint8_t* pkR, size_t pkR_len, const uint8_t* pt, size_t pt_len,
    const uint8_t* aad, size_t aad_len, const uint8_t* info, size_t info_len,
    const char* cover, const char* out) try
{
    auto r = crypto::HpkeStegoSeal::seal(
        sp(pkR, pkR_len), sp(pt, pt_len),
        aad ? sp(aad, aad_len) : std::span<const uint8_t>{},
        info ? sp(info, info_len) : std::span<const uint8_t>{},
        cover ? cover : "", out ? out : "");
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());   // the public KEM encapsulation `enc`
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_hpke_stego_open(
    const uint8_t* skR, size_t skR_len, const uint8_t* enc, size_t enc_len,
    const uint8_t* aad, size_t aad_len, const uint8_t* info, size_t info_len,
    const char* stego) try
{
    auto r = crypto::HpkeStegoSeal::open(
        sp(skR, skR_len), sp(enc, enc_len),
        aad ? sp(aad, aad_len) : std::span<const uint8_t>{},
        info ? sp(info, info_len) : std::span<const uint8_t>{},
        stego ? stego : "");
    if (r.is_err()) return err_buf(r.error().message);
    return { to_cbuf(std::span<const uint8_t>(r.value())), nullptr };
} CL_FAIL_BUFRES

namespace {

std::span<const uint8_t> opt_span(const uint8_t* p, size_t n) {
    return p ? sp(p, n) : std::span<const uint8_t>{};
}

CryptoBufferResult plaintext_out(crypto::Result<crypto::Bytes>& r) {
    if (r.is_err()) return err_buf(r.error().message);
    auto& pt = r.value();
    CryptoBufferResult out{ to_cbuf(std::span<const uint8_t>(pt)), nullptr };
    sodium_memzero(pt.data(), pt.size());
    return out;
}

}

CRYPTO_API CryptoBufferResult cipherbird_physical_seal_bytes(
    const uint8_t* key_media, size_t media_len,
    const uint8_t* plaintext, size_t pt_len,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* cover, size_t cover_len, uint8_t cover_format) try
{
    if (!known_format(cover_format)) return err_buf(kUnknownFormat);
    return bytes_out(crypto::PhysicalSeal::seal_bytes(
        sp(key_media, media_len), sp(plaintext, pt_len), opt_span(aad, aad_len),
        sp(cover, cover_len), MediaFormat(cover_format)));
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_physical_open_bytes(
    const uint8_t* key_media, size_t media_len,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* stego, size_t stego_len, uint8_t stego_format) try
{
    if (!known_format(stego_format)) return err_buf(kUnknownFormat);
    auto r = crypto::PhysicalSeal::open_bytes(
        sp(key_media, media_len), opt_span(aad, aad_len),
        sp(stego, stego_len), MediaFormat(stego_format));
    return plaintext_out(r);
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_image_factor_seal_bytes(
    const uint8_t* oprf_secret_seed, size_t seed_len,
    const uint8_t* reference_image, size_t image_len,
    const uint8_t* plaintext, size_t pt_len,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* cover, size_t cover_len, uint8_t cover_format) try
{
    if (!known_format(cover_format)) return err_buf(kUnknownFormat);
    return bytes_out(crypto::ImageFactorSeal::seal_bytes(
        sp(oprf_secret_seed, seed_len), sp(reference_image, image_len),
        sp(plaintext, pt_len), opt_span(aad, aad_len),
        sp(cover, cover_len), MediaFormat(cover_format)));
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_image_factor_open_bytes(
    const uint8_t* oprf_secret_seed, size_t seed_len,
    const uint8_t* reference_image, size_t image_len,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* stego, size_t stego_len, uint8_t stego_format) try
{
    if (!known_format(stego_format)) return err_buf(kUnknownFormat);
    auto r = crypto::ImageFactorSeal::open_bytes(
        sp(oprf_secret_seed, seed_len), sp(reference_image, image_len),
        opt_span(aad, aad_len), sp(stego, stego_len), MediaFormat(stego_format));
    return plaintext_out(r);
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_hpke_stego_seal_bytes(
    const uint8_t* pkR, size_t pkR_len,
    const uint8_t* plaintext, size_t pt_len,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* info, size_t info_len,
    const uint8_t* cover, size_t cover_len, uint8_t cover_format,
    CryptoBuffer* out_enc) try
{
    if (!out_enc) return err_buf("invalid argument: out_enc is NULL");
    *out_enc = CryptoBuffer{ nullptr, 0 };
    if (!known_format(cover_format)) return err_buf(kUnknownFormat);
    auto r = crypto::HpkeStegoSeal::seal_bytes(
        sp(pkR, pkR_len), sp(plaintext, pt_len), opt_span(aad, aad_len),
        opt_span(info, info_len), sp(cover, cover_len), MediaFormat(cover_format));
    if (r.is_err()) return err_buf(r.error().message);
    CryptoBuffer enc_buf = to_cbuf(r.value().enc.span());
    CryptoBuffer carrier_buf{ nullptr, 0 };
    try {
        carrier_buf = to_cbuf(std::span<const uint8_t>(r.value().carrier));
    } catch (...) {
        cipherbird_buffer_free(&enc_buf);
        throw;
    }
    *out_enc = enc_buf;
    return { carrier_buf, nullptr };
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_hpke_stego_open_bytes(
    const uint8_t* skR, size_t skR_len,
    const uint8_t* enc, size_t enc_len,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* info, size_t info_len,
    const uint8_t* stego, size_t stego_len, uint8_t stego_format) try
{
    if (!known_format(stego_format)) return err_buf(kUnknownFormat);
    auto r = crypto::HpkeStegoSeal::open_bytes(
        sp(skR, skR_len), sp(enc, enc_len), opt_span(aad, aad_len),
        opt_span(info, info_len), sp(stego, stego_len), MediaFormat(stego_format));
    return plaintext_out(r);
} CL_FAIL_BUFRES

#endif /* CIPHERBIRD_HAS_STEGO */

}
#endif
