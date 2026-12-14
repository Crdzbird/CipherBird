/*
 * Flagship and Fortress: the sealed-messaging tiers, one-shot and
 * streaming.
 */
#include "internal.hpp"

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
#include <cipherbird/flagship.hpp>

extern "C" {

#if defined(CIPHERBIRD_HAS_OPENSSL) && defined(CIPHERBIRD_HAS_PQ) && defined(CIPHERBIRD_HAS_NATIVE_COMBINERS)

struct cipherbird_sealed_sealer_s {
    std::optional<crypto::Flagship::StreamSealer> fl;
    std::optional<crypto::Fortress::StreamSealer> fo;
};
struct cipherbird_sealed_opener_s {
    std::optional<crypto::Flagship::StreamOpener> fl;
    std::optional<crypto::Fortress::StreamOpener> fo;
};

CRYPTO_API CryptoKeyPair cipherbird_sealed_generate_recipient(int tier) try {
    if (tier == CIPHERBIRD_SEALED_FORTRESS) { auto r = crypto::Fortress::generate_recipient();
        return keypair_result(r); }
    auto r = crypto::Flagship::generate_recipient();
    return keypair_result(r);
} CL_FAIL_KP

CRYPTO_API CryptoKeyPair cipherbird_sealed_generate_sender(int tier) try {
    if (tier == CIPHERBIRD_SEALED_FORTRESS) { auto r = crypto::Fortress::generate_sender();
        return keypair_result(r); }
    auto r = crypto::Flagship::generate_sender();
    return keypair_result(r);
} CL_FAIL_KP

CRYPTO_API CryptoBufferResult cipherbird_sealed_seal(
    int tier, const uint8_t* pt, size_t pt_len,
    const uint8_t* rpub, size_t rpub_len, const uint8_t* ssec, size_t ssec_len,
    const uint8_t* aad, size_t aad_len, const uint8_t* purpose, size_t purpose_len) try {
    auto go = [&](auto tag) {
        using P = decltype(tag);
        auto r = P::seal(sp(pt, pt_len), sp(rpub, rpub_len), sp(ssec, ssec_len),
                         opt_sp(aad, aad_len), opt_sp(purpose, purpose_len));
        return buf_result(r);
    };
    return tier == CIPHERBIRD_SEALED_FORTRESS ? go(crypto::Fortress{}) : go(crypto::Flagship{});
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_sealed_open(
    int tier, const uint8_t* env, size_t env_len,
    const uint8_t* rsec, size_t rsec_len, const uint8_t* rpub, size_t rpub_len,
    const uint8_t* spub, size_t spub_len, const uint8_t* aad, size_t aad_len,
    const uint8_t* purpose, size_t purpose_len) try {
    auto go = [&](auto tag) {
        using P = decltype(tag);
        auto r = P::open(sp(env, env_len), sp(rsec, rsec_len), sp(rpub, rpub_len),
                         sp(spub, spub_len), opt_sp(aad, aad_len), opt_sp(purpose, purpose_len));
        return buf_result(r);
    };
    return tier == CIPHERBIRD_SEALED_FORTRESS ? go(crypto::Fortress{}) : go(crypto::Flagship{});
} CL_FAIL_BUFRES

CRYPTO_API CryptoSealedInfo cipherbird_sealed_inspect(const uint8_t* env, size_t env_len) try {
    CryptoSealedInfo out{};
    auto info = crypto::Flagship::inspect(sp(env, env_len)); // header parse is tier-agnostic
    if (info.is_err()) return out;
    out.ok = 1;
    out.version = info.value().version;
    out.suite = info.value().suite;
    out.streaming = info.value().streaming ? 1 : 0;
    std::memcpy(out.fingerprint, info.value().recipient_fingerprint.data(), 16);
    out.kem_ciphertext_len = info.value().kem_ciphertext_len;
    return out;
} catch (...) { return CryptoSealedInfo{}; }

CRYPTO_API int cipherbird_sealed_addressed_to(
    const uint8_t* env, size_t env_len, const uint8_t* rpub, size_t rpub_len) try {
    return crypto::Flagship::addressed_to(sp(env, env_len), sp(rpub, rpub_len)) ? 1 : 0;
} CL_FAIL_INT

CRYPTO_API CryptoSealedSealer cipherbird_sealed_sealer_begin(
    int tier, const uint8_t* rpub, size_t rpub_len, const uint8_t* ssec, size_t ssec_len,
    const uint8_t* purpose, size_t purpose_len, char** out_error) try {
    clear_error(out_error);
    auto impl = std::make_unique<cipherbird_sealed_sealer_s>();
    if (tier == CIPHERBIRD_SEALED_FORTRESS) {
        auto r = crypto::Fortress::StreamSealer::begin(sp(rpub, rpub_len), sp(ssec, ssec_len), opt_sp(purpose, purpose_len));
        if (r.is_err()) { set_error(out_error, r.error().message); return nullptr; }
        impl->fo.emplace(std::move(r.value()));
    } else {
        auto r = crypto::Flagship::StreamSealer::begin(sp(rpub, rpub_len), sp(ssec, ssec_len), opt_sp(purpose, purpose_len));
        if (r.is_err()) { set_error(out_error, r.error().message); return nullptr; }
        impl->fl.emplace(std::move(r.value()));
    }
    return impl.release();
} CL_FAIL_HANDLE

CRYPTO_API CryptoBufferResult cipherbird_sealed_sealer_preamble(CryptoSealedSealer h) try {
    if (!h) return err_buf("sealed: null sealer");
    if (h->fl) return ok_buf(h->fl->preamble());
    if (h->fo) return ok_buf(h->fo->preamble());
    return err_buf("sealed: invalid sealer");
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_sealed_sealer_push(
    CryptoSealedSealer h, const uint8_t* chunk, size_t chunk_len) try {
    if (!h) return err_buf("sealed: null sealer");
    if (h->fl) { auto r = h->fl->push(sp(chunk, chunk_len)); return buf_result(r); }
    if (h->fo) { auto r = h->fo->push(sp(chunk, chunk_len)); return buf_result(r); }
    return err_buf("sealed: invalid sealer");
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_sealed_sealer_finalize(
    CryptoSealedSealer h, const uint8_t* last, size_t last_len, CryptoBuffer* out_trailer) try {
    if (out_trailer) *out_trailer = CryptoBuffer{nullptr, 0};
    if (!h) return err_buf("sealed: null sealer");
    if (h->fl) {
        auto r = h->fl->finalize(opt_sp(last, last_len));
        if (r.is_err()) return err_buf(r.error().message);
        if (out_trailer) *out_trailer = to_cbuf(r.value().trailer);
        return ok_buf(r.value().ciphertext);
    }
    if (h->fo) {
        auto r = h->fo->finalize(opt_sp(last, last_len));
        if (r.is_err()) return err_buf(r.error().message);
        if (out_trailer) *out_trailer = to_cbuf(r.value().trailer);
        return ok_buf(r.value().ciphertext);
    }
    return err_buf("sealed: invalid sealer");
} CL_FAIL_BUFRES

CRYPTO_API void cipherbird_sealed_sealer_free(CryptoSealedSealer h) {
    delete h;
}

CRYPTO_API CryptoSealedOpener cipherbird_sealed_opener_begin(
    int tier, const uint8_t* preamble, size_t pre_len,
    const uint8_t* rsec, size_t rsec_len, const uint8_t* rpub, size_t rpub_len,
    const uint8_t* spub, size_t spub_len, const uint8_t* purpose, size_t purpose_len,
    char** out_error) try {
    clear_error(out_error);
    auto impl = std::make_unique<cipherbird_sealed_opener_s>();
    if (tier == CIPHERBIRD_SEALED_FORTRESS) {
        auto r = crypto::Fortress::StreamOpener::begin(sp(preamble, pre_len), sp(rsec, rsec_len),
                    sp(rpub, rpub_len), sp(spub, spub_len), opt_sp(purpose, purpose_len));
        if (r.is_err()) { set_error(out_error, r.error().message); return nullptr; }
        impl->fo.emplace(std::move(r.value()));
    } else {
        auto r = crypto::Flagship::StreamOpener::begin(sp(preamble, pre_len), sp(rsec, rsec_len),
                    sp(rpub, rpub_len), sp(spub, spub_len), opt_sp(purpose, purpose_len));
        if (r.is_err()) { set_error(out_error, r.error().message); return nullptr; }
        impl->fl.emplace(std::move(r.value()));
    }
    return impl.release();
} CL_FAIL_HANDLE

CRYPTO_API CryptoBufferResult cipherbird_sealed_opener_pull(
    CryptoSealedOpener h, const uint8_t* ct, size_t ct_len, int* out_final) try {
    if (out_final) *out_final = 0;
    if (!h) return err_buf("sealed: null opener");
    if (h->fl) { auto r = h->fl->pull(sp(ct, ct_len)); if (r.is_err()) return err_buf(r.error().message);
        if (out_final) *out_final = r.value().final ? 1 : 0; return ok_buf(r.value().plaintext); }
    if (h->fo) { auto r = h->fo->pull(sp(ct, ct_len)); if (r.is_err()) return err_buf(r.error().message);
        if (out_final) *out_final = r.value().final ? 1 : 0; return ok_buf(r.value().plaintext); }
    return err_buf("sealed: invalid opener");
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_sealed_opener_finalize(
    CryptoSealedOpener h, const uint8_t* trailer, size_t trailer_len) try {
    if (!h) return err_buf("sealed: null opener");
    if (h->fl) { auto r = h->fl->finalize(sp(trailer, trailer_len)); return r.is_err() ? err_buf(r.error().message) : CryptoBufferResult{ null_buf(), nullptr }; }
    if (h->fo) { auto r = h->fo->finalize(sp(trailer, trailer_len)); return r.is_err() ? err_buf(r.error().message) : CryptoBufferResult{ null_buf(), nullptr }; }
    return err_buf("sealed: invalid opener");
} CL_FAIL_BUFRES

CRYPTO_API void cipherbird_sealed_opener_free(CryptoSealedOpener h) {
    delete h;
}

#else  // Suite requires OpenSSL + PQ — ABI-stable stubs otherwise

static CryptoBufferResult sealed_unavailable() {
    return err_buf("Suite requires OpenSSL + post-quantum support — not compiled in");
}

CRYPTO_API CryptoKeyPair cipherbird_sealed_generate_recipient(int) { return CryptoKeyPair{}; }
CRYPTO_API CryptoKeyPair cipherbird_sealed_generate_sender(int) { return CryptoKeyPair{}; }
CRYPTO_API CryptoBufferResult cipherbird_sealed_seal(int, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, size_t) { return sealed_unavailable(); }
CRYPTO_API CryptoBufferResult cipherbird_sealed_open(int, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, size_t) { return sealed_unavailable(); }
CRYPTO_API CryptoSealedInfo cipherbird_sealed_inspect(const uint8_t*, size_t) { return CryptoSealedInfo{}; }
CRYPTO_API int cipherbird_sealed_addressed_to(const uint8_t*, size_t, const uint8_t*, size_t) { return 0; }
CRYPTO_API CryptoSealedSealer cipherbird_sealed_sealer_begin(int, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, size_t, char** e) { if (e) *e = dup_err_cstr("Suite requires OpenSSL + post-quantum support — not compiled in"); return nullptr; }
CRYPTO_API CryptoBufferResult cipherbird_sealed_sealer_preamble(CryptoSealedSealer) { return sealed_unavailable(); }
CRYPTO_API CryptoBufferResult cipherbird_sealed_sealer_push(CryptoSealedSealer, const uint8_t*, size_t) { return sealed_unavailable(); }
CRYPTO_API CryptoBufferResult cipherbird_sealed_sealer_finalize(CryptoSealedSealer, const uint8_t*, size_t, CryptoBuffer* t) { if (t) *t = CryptoBuffer{nullptr, 0}; return sealed_unavailable(); }
CRYPTO_API void cipherbird_sealed_sealer_free(CryptoSealedSealer) {}
CRYPTO_API CryptoSealedOpener cipherbird_sealed_opener_begin(int, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, size_t, char** e) { if (e) *e = dup_err_cstr("Suite requires OpenSSL + post-quantum support — not compiled in"); return nullptr; }
CRYPTO_API CryptoBufferResult cipherbird_sealed_opener_pull(CryptoSealedOpener, const uint8_t*, size_t, int* f) { if (f) *f = 0; return sealed_unavailable(); }
CRYPTO_API CryptoBufferResult cipherbird_sealed_opener_finalize(CryptoSealedOpener, const uint8_t*, size_t) { return sealed_unavailable(); }
CRYPTO_API void cipherbird_sealed_opener_free(CryptoSealedOpener) {}
#endif // CIPHERBIRD_HAS_OPENSSL && CIPHERBIRD_HAS_PQ

}
#endif
