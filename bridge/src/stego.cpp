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

#ifdef CIPHERBIRD_HAS_STEGO
static_assert(CIPHERBIRD_MEDIA_PPM == static_cast<int>(crypto::stego::MediaFormat::PPM_IMAGE));
static_assert(CIPHERBIRD_MEDIA_WAV == static_cast<int>(crypto::stego::MediaFormat::WAV_AUDIO));
static_assert(CIPHERBIRD_MEDIA_CRVF == static_cast<int>(crypto::stego::MediaFormat::CRVF_VIDEO));
static_assert(CIPHERBIRD_MEDIA_BMP == static_cast<int>(crypto::stego::MediaFormat::BMP_IMAGE));
static_assert(CIPHERBIRD_MEDIA_PNG == static_cast<int>(crypto::stego::MediaFormat::PNG_IMAGE));
static_assert(CIPHERBIRD_MEDIA_FLAC == static_cast<int>(crypto::stego::MediaFormat::FLAC_AUDIO));
static_assert(CIPHERBIRD_MEDIA_AVI == static_cast<int>(crypto::stego::MediaFormat::AVI_VIDEO));
static_assert(CIPHERBIRD_MEDIA_GIF == static_cast<int>(crypto::stego::MediaFormat::GIF_IMAGE));
static_assert(CIPHERBIRD_MEDIA_JPEG == static_cast<int>(crypto::stego::MediaFormat::JPEG_IMAGE));
static_assert(CIPHERBIRD_MEDIA_MP3 == static_cast<int>(crypto::stego::MediaFormat::MP3_AUDIO));
static_assert(CIPHERBIRD_MEDIA_MP4 == static_cast<int>(crypto::stego::MediaFormat::MP4_VIDEO));
static_assert(CIPHERBIRD_MEDIA_UNKNOWN == static_cast<int>(crypto::stego::MediaFormat::UNKNOWN));
static_assert(CIPHERBIRD_FEC_NONE == static_cast<int>(crypto::stego::fec::Scheme::None));
static_assert(CIPHERBIRD_FEC_REPETITION_3 == static_cast<int>(crypto::stego::fec::Scheme::Repetition3));
static_assert(CIPHERBIRD_FEC_REPETITION_5 == static_cast<int>(crypto::stego::fec::Scheme::Repetition5));
static_assert(CIPHERBIRD_FEC_HAMMING_7_4 == static_cast<int>(crypto::stego::fec::Scheme::Hamming74));
#endif

extern "C" {

#ifdef CIPHERBIRD_HAS_STEGO

CRYPTO_API CryptoStatus cipherbird_stego_embed(
    const char* cover_path,
    const uint8_t* payload, size_t payload_len,
    const char* output_path) try {
    auto r = crypto::stego::StegoEngine::embed(cover_path, sp(payload, payload_len), output_path);
    return status_of(r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_stego_extract(const char* stego_path, CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::stego::StegoEngine::extract(stego_path);
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_stego_capacity(const char* cover_path, size_t* out_capacity) try {
    CL_OUT(out_capacity);
    auto r = crypto::stego::StegoEngine::capacity(cover_path);
    if (r.is_err()) return fail_from(r.error().message);
    *out_capacity = r.value().max_payload_bytes;
    return succeed();
} CL_STATUS

/* Keyed steganography */
CRYPTO_API CryptoStatus cipherbird_stego_embed_keyed(
    const char* cover_path,
    const uint8_t* payload, size_t payload_len,
    const char* output_path,
    const uint8_t* key, size_t key_len) try {
    crypto::stego::StegoParams p;
    if (key && key_len) p.key.assign(key, key + key_len);
    auto r = crypto::stego::StegoEngine::embed(cover_path, sp(payload, payload_len), output_path, p);
    return status_of(r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_stego_extract_keyed(
    const char* stego_path,
    const uint8_t* key, size_t key_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    crypto::stego::StegoParams p;
    if (key && key_len) p.key.assign(key, key + key_len);
    auto r = crypto::stego::StegoEngine::extract(stego_path, p);
    return put_result(out, r);
} CL_STATUS

/* Always-encrypt stego (AEAD-then-hide) */
CRYPTO_API CryptoStatus cipherbird_stego_embed_encrypted(
    const char* cover_path,
    const uint8_t* plaintext, size_t pt_len,
    const char* output_path,
    const uint8_t* master_key, size_t key_len) try {
    auto r = crypto::stego::StegoEngine::embed_encrypted(
        cover_path, sp(plaintext, pt_len), output_path, sp(master_key, key_len));
    return status_of(r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_stego_extract_decrypt(
    const char* stego_path,
    const uint8_t* master_key, size_t key_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::stego::StegoEngine::extract_decrypt(stego_path, sp(master_key, key_len));
    return put_result(out, r);
} CL_STATUS

/* PhysicalSeal: two-factor media-entropy seal */
CRYPTO_API CryptoStatus cipherbird_physical_seal(
    const char* key_media_path,
    const uint8_t* plaintext, size_t pt_len,
    const uint8_t* aad, size_t aad_len,
    const char* cover_path,
    const char* output_path) try {
    auto r = crypto::PhysicalSeal::seal(
        key_media_path, sp(plaintext, pt_len),
        opt_sp(aad, aad_len),
        cover_path, output_path);
    return status_of(r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_physical_open(
    const char* key_media_path,
    const uint8_t* aad, size_t aad_len,
    const char* stego_path,
    CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::PhysicalSeal::open(
        key_media_path,
        opt_sp(aad, aad_len),
        stego_path);
    return put_result(out, r);
} CL_STATUS

/* Forward error correction */
CRYPTO_API CryptoStatus cipherbird_fec_encode(
    const uint8_t* data, size_t len, int scheme,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (scheme < CIPHERBIRD_FEC_NONE || scheme > CIPHERBIRD_FEC_HAMMING_7_4) return fail(CIPHERBIRD_E_ARGUMENT, "FEC: invalid scheme (0-3)");
    auto enc = crypto::stego::fec::encode(
        sp(data, len), static_cast<crypto::stego::fec::Scheme>(scheme));
    return put(out, enc);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_fec_decode(
    const uint8_t* data, size_t len, int scheme, size_t original_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (scheme < CIPHERBIRD_FEC_NONE || scheme > CIPHERBIRD_FEC_HAMMING_7_4) return fail(CIPHERBIRD_E_ARGUMENT, "FEC: invalid scheme (0-3)");
    auto r = crypto::stego::fec::decode(
        sp(data, len), static_cast<crypto::stego::fec::Scheme>(scheme), original_len);
    return put_result(out, r);
} CL_STATUS

/* Carrier analysis */
namespace {

CryptoStatus inspection_out(CryptoFileInspection* out,
                            const crypto::Result<crypto::stego::FileInspection>& r) {
    if (r.is_err()) return fail_from(r.error().message);
    const auto& v = r.value();
    *out = CryptoFileInspection{
        v.parses ? 1 : 0,
        static_cast<uint8_t>(v.format),
        v.ext_matches ? 1 : 0,
        static_cast<uint64_t>(v.width),
        static_cast<uint64_t>(v.height),
        static_cast<uint64_t>(v.file_size),
        dup_str(v.detail) };
    return succeed();
}

CryptoStatus hidden_out(CryptoHiddenDataReport* out,
                        const crypto::Result<crypto::stego::HiddenDataReport>& r) {
    if (r.is_err()) return fail_from(r.error().message);
    const auto& v = r.value();
    *out = CryptoHiddenDataReport{
        v.cipherbird_payload ? 1 : 0,
        v.lsb_chi_square,
        v.lsb_embedding_likelihood,
        static_cast<uint64_t>(v.samples_analysed),
        dup_str(v.note) };
    return succeed();
}

}

CRYPTO_API CryptoStatus cipherbird_stego_inspect(const char* path, CryptoFileInspection* out) try {
    CL_OUT(out);
    return inspection_out(out, crypto::stego::StegoAnalyzer::inspect(path ? path : ""));
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_stego_content_digest(const char* path, CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::stego::StegoAnalyzer::content_digest(path ? path : "");
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_stego_detect_hidden(const char* path, CryptoHiddenDataReport* out) try {
    CL_OUT(out);
    return hidden_out(out, crypto::stego::StegoAnalyzer::detect_hidden(path ? path : ""));
} CL_STATUS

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

CryptoStatus carrier_out(CryptoBuffer* out, const crypto::Result<void>& r, const crypto::Bytes& carrier) {
    if (r.is_err()) return fail_from(r.error().message);
    return put(out, carrier);
}

constexpr const char* kUnknownFormat = "stego: unknown media format";

CryptoStatus unknown_format() {
    return fail(CIPHERBIRD_E_ARGUMENT, kUnknownFormat);
}

/* Copies a recovered plaintext into *out and wipes the C++ copy, also when
 * the copy cannot be allocated. */
CryptoStatus plaintext_out(CryptoBuffer* out, crypto::Result<crypto::Bytes>& r) {
    if (r.is_err()) return fail_from(r.error().message);
    auto& pt = r.value();
    CryptoBuffer copy{};
    try {
        copy = to_cbuf(std::span<const uint8_t>(pt));
    } catch (...) {
        sodium_memzero(pt.data(), pt.size());
        throw;
    }
    sodium_memzero(pt.data(), pt.size());
    *out = copy;
    return succeed();
}

}

CRYPTO_API CryptoStatus cipherbird_stego_embed_bytes(
    const uint8_t* cover, size_t cover_len, uint8_t format,
    const uint8_t* payload, size_t payload_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!known_format(format)) return unknown_format();
    crypto::Bytes carrier;
    auto r = crypto::stego::StegoEngine::embed(media_in(cover, cover_len), MediaFormat(format),
                                               sp(payload, payload_len), MediaOut::into(carrier));
    return carrier_out(out, r, carrier);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_stego_extract_bytes(
    const uint8_t* stego, size_t stego_len, uint8_t format,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!known_format(format)) return unknown_format();
    return put_result(out, crypto::stego::StegoEngine::extract(media_in(stego, stego_len), MediaFormat(format)));
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_stego_capacity_bytes(
    const uint8_t* cover, size_t cover_len, uint8_t format,
    size_t* out_capacity) try {
    CL_OUT(out_capacity);
    if (!known_format(format)) return unknown_format();
    auto r = crypto::stego::StegoEngine::capacity(media_in(cover, cover_len), MediaFormat(format));
    if (r.is_err()) return fail_from(r.error().message);
    *out_capacity = r.value().max_payload_bytes;
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_stego_embed_keyed_bytes(
    const uint8_t* cover, size_t cover_len, uint8_t format,
    const uint8_t* payload, size_t payload_len,
    const uint8_t* key, size_t key_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!known_format(format)) return unknown_format();
    crypto::stego::StegoParams p;
    const auto k = sp(key, key_len);
    p.key.assign(k.begin(), k.end());
    crypto::Bytes carrier;
    auto r = crypto::stego::StegoEngine::embed(media_in(cover, cover_len), MediaFormat(format),
                                               sp(payload, payload_len), MediaOut::into(carrier), p);
    sodium_memzero(p.key.data(), p.key.size());
    return carrier_out(out, r, carrier);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_stego_extract_keyed_bytes(
    const uint8_t* stego, size_t stego_len, uint8_t format,
    const uint8_t* key, size_t key_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!known_format(format)) return unknown_format();
    crypto::stego::StegoParams p;
    const auto k = sp(key, key_len);
    p.key.assign(k.begin(), k.end());
    auto r = crypto::stego::StegoEngine::extract(media_in(stego, stego_len), MediaFormat(format), p);
    sodium_memzero(p.key.data(), p.key.size());
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_stego_embed_encrypted_bytes(
    const uint8_t* cover, size_t cover_len, uint8_t format,
    const uint8_t* plaintext, size_t pt_len,
    const uint8_t* master_key, size_t key_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!known_format(format)) return unknown_format();
    crypto::Bytes carrier;
    auto r = crypto::stego::StegoEngine::embed_encrypted(
        media_in(cover, cover_len), MediaFormat(format), sp(plaintext, pt_len),
        MediaOut::into(carrier), sp(master_key, key_len));
    return carrier_out(out, r, carrier);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_stego_extract_decrypt_bytes(
    const uint8_t* stego, size_t stego_len, uint8_t format,
    const uint8_t* master_key, size_t key_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!known_format(format)) return unknown_format();
    auto r = crypto::stego::StegoEngine::extract_decrypt(
        media_in(stego, stego_len), MediaFormat(format), sp(master_key, key_len));
    return plaintext_out(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_stego_inspect_bytes(
    const uint8_t* media, size_t media_len, uint8_t format,
    CryptoFileInspection* out) try {
    CL_OUT(out);
    if (!known_format(format)) return unknown_format();
    return inspection_out(out, crypto::stego::StegoAnalyzer::inspect(
        media_in(media, media_len), MediaFormat(format)));
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_stego_content_digest_bytes(
    const uint8_t* media, size_t media_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::stego::StegoAnalyzer::content_digest(media_in(media, media_len));
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_stego_detect_hidden_bytes(
    const uint8_t* media, size_t media_len, uint8_t format,
    CryptoHiddenDataReport* out) try {
    CL_OUT(out);
    if (!known_format(format)) return unknown_format();
    return hidden_out(out, crypto::stego::StegoAnalyzer::detect_hidden(
        media_in(media, media_len), MediaFormat(format)));
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_entropy_assess_file_health(
    const char* path, size_t max_bytes,
    CryptoHealthReport* out) try {
    CL_OUT(out);
    auto r = crypto::entropy::MediaEntropy::assess_file_health(
        path ? path : "", max_bytes ? max_bytes : (1u << 20));
    if (r.is_err()) return fail_from(r.error().message);
    const auto& v = r.value();
    *out = CryptoHealthReport{
        v.min_entropy_per_byte,
        static_cast<uint64_t>(v.longest_run),
        static_cast<uint64_t>(v.max_window_count),
        v.rct_passed ? 1 : 0,
        v.apt_passed ? 1 : 0 };
    return succeed();
} CL_STATUS

/* ImageFactorSeal (C2) */
CRYPTO_API CryptoStatus cipherbird_image_factor_seal(
    const uint8_t* oprf_seed, size_t seed_len, const char* ref_img,
    const uint8_t* pt, size_t pt_len, const uint8_t* aad, size_t aad_len,
    const char* cover, const char* output_path) try {
    auto r = crypto::ImageFactorSeal::seal(
        sp(oprf_seed, seed_len), ref_img ? ref_img : "",
        sp(pt, pt_len), opt_sp(aad, aad_len),
        cover ? cover : "", output_path ? output_path : "");
    return status_of(r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_image_factor_open(
    const uint8_t* oprf_seed, size_t seed_len, const char* ref_img,
    const uint8_t* aad, size_t aad_len, const char* stego,
    CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::ImageFactorSeal::open(
        sp(oprf_seed, seed_len), ref_img ? ref_img : "",
        opt_sp(aad, aad_len), stego ? stego : "");
    return put_result(out, r);
} CL_STATUS

/* HpkeStegoSeal (C3) */
CRYPTO_API CryptoStatus cipherbird_hpke_stego_seal(
    const uint8_t* pkR, size_t pkR_len, const uint8_t* pt, size_t pt_len,
    const uint8_t* aad, size_t aad_len, const uint8_t* info, size_t info_len,
    const char* cover, const char* output_path,
    CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::HpkeStegoSeal::seal(
        sp(pkR, pkR_len), sp(pt, pt_len),
        opt_sp(aad, aad_len),
        opt_sp(info, info_len),
        cover ? cover : "", output_path ? output_path : "");
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_hpke_stego_open(
    const uint8_t* skR, size_t skR_len, const uint8_t* enc, size_t enc_len,
    const uint8_t* aad, size_t aad_len, const uint8_t* info, size_t info_len,
    const char* stego,
    CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::HpkeStegoSeal::open(
        sp(skR, skR_len), sp(enc, enc_len),
        opt_sp(aad, aad_len),
        opt_sp(info, info_len),
        stego ? stego : "");
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_physical_seal_bytes(
    const uint8_t* key_media, size_t media_len,
    const uint8_t* plaintext, size_t pt_len,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* cover, size_t cover_len, uint8_t cover_format,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!known_format(cover_format)) return unknown_format();
    return put_result(out, crypto::PhysicalSeal::seal_bytes(
        sp(key_media, media_len), sp(plaintext, pt_len), opt_sp(aad, aad_len),
        sp(cover, cover_len), MediaFormat(cover_format)));
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_physical_open_bytes(
    const uint8_t* key_media, size_t media_len,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* stego, size_t stego_len, uint8_t stego_format,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!known_format(stego_format)) return unknown_format();
    auto r = crypto::PhysicalSeal::open_bytes(
        sp(key_media, media_len), opt_sp(aad, aad_len),
        sp(stego, stego_len), MediaFormat(stego_format));
    return plaintext_out(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_image_factor_seal_bytes(
    const uint8_t* oprf_secret_seed, size_t seed_len,
    const uint8_t* reference_image, size_t image_len,
    const uint8_t* plaintext, size_t pt_len,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* cover, size_t cover_len, uint8_t cover_format,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!known_format(cover_format)) return unknown_format();
    return put_result(out, crypto::ImageFactorSeal::seal_bytes(
        sp(oprf_secret_seed, seed_len), sp(reference_image, image_len),
        sp(plaintext, pt_len), opt_sp(aad, aad_len),
        sp(cover, cover_len), MediaFormat(cover_format)));
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_image_factor_open_bytes(
    const uint8_t* oprf_secret_seed, size_t seed_len,
    const uint8_t* reference_image, size_t image_len,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* stego, size_t stego_len, uint8_t stego_format,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!known_format(stego_format)) return unknown_format();
    auto r = crypto::ImageFactorSeal::open_bytes(
        sp(oprf_secret_seed, seed_len), sp(reference_image, image_len),
        opt_sp(aad, aad_len), sp(stego, stego_len), MediaFormat(stego_format));
    return plaintext_out(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_hpke_stego_seal_bytes(
    const uint8_t* pkR, size_t pkR_len,
    const uint8_t* plaintext, size_t pt_len,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* info, size_t info_len,
    const uint8_t* cover, size_t cover_len, uint8_t cover_format,
    CryptoBuffer* out_enc,
    CryptoBuffer* out) try {
    CL_OUT(out_enc);
    CL_OUT(out);
    if (!known_format(cover_format)) return unknown_format();
    auto r = crypto::HpkeStegoSeal::seal_bytes(
        sp(pkR, pkR_len), sp(plaintext, pt_len), opt_sp(aad, aad_len),
        opt_sp(info, info_len), sp(cover, cover_len), MediaFormat(cover_format));
    if (r.is_err()) return fail_from(r.error().message);
    CryptoBuffer enc_buf = to_cbuf(r.value().enc.span());
    CryptoBuffer carrier_buf{ nullptr, 0 };
    try {
        carrier_buf = to_cbuf(std::span<const uint8_t>(r.value().carrier));
    } catch (...) {
        cipherbird_buffer_free(&enc_buf);
        throw;
    }
    *out_enc = enc_buf;
    *out = carrier_buf;
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_hpke_stego_open_bytes(
    const uint8_t* skR, size_t skR_len,
    const uint8_t* enc, size_t enc_len,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* info, size_t info_len,
    const uint8_t* stego, size_t stego_len, uint8_t stego_format,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!known_format(stego_format)) return unknown_format();
    auto r = crypto::HpkeStegoSeal::open_bytes(
        sp(skR, skR_len), sp(enc, enc_len), opt_sp(aad, aad_len),
        opt_sp(info, info_len), sp(stego, stego_len), MediaFormat(stego_format));
    return plaintext_out(out, r);
} CL_STATUS

#endif /* CIPHERBIRD_HAS_STEGO */

}
#endif
