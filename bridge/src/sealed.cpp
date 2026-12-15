/*
 * Flagship and Fortress: the sealed-messaging tiers, one-shot and
 * streaming.
 */
#include "internal.hpp"

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
#include <cipherbird/flagship.hpp>

namespace {
struct SealedFinal { CryptoBuffer ciphertext; CryptoBuffer trailer; };

/* Both outputs of a sealer finalize, or neither. */
template <class F>
CryptoStatus put_finalized(CryptoBuffer* out, CryptoBuffer* out_trailer, const F& f) {
    const auto both = to_cbuf_all<SealedFinal>(f.ciphertext, f.trailer);
    *out_trailer = both.trailer;
    *out = both.ciphertext;
    return succeed();
}
}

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

CRYPTO_API CryptoStatus cipherbird_sealed_generate_recipient(int tier, CryptoKeyPair* out) try {
    CL_OUT(out);
    if (tier == CIPHERBIRD_SEALED_FORTRESS) { auto r = crypto::Fortress::generate_recipient();
        return put_keypair(out, r); }
    auto r = crypto::Flagship::generate_recipient();
    return put_keypair(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_sealed_generate_sender(int tier, CryptoKeyPair* out) try {
    CL_OUT(out);
    if (tier == CIPHERBIRD_SEALED_FORTRESS) { auto r = crypto::Fortress::generate_sender();
        return put_keypair(out, r); }
    auto r = crypto::Flagship::generate_sender();
    return put_keypair(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_sealed_seal(
    int tier, const uint8_t* pt, size_t pt_len,
    const uint8_t* rpub, size_t rpub_len, const uint8_t* ssec, size_t ssec_len,
    const uint8_t* aad, size_t aad_len, const uint8_t* purpose, size_t purpose_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    auto go = [&](auto tag) {
        using P = decltype(tag);
        auto r = P::seal(sp(pt, pt_len), sp(rpub, rpub_len), sp(ssec, ssec_len),
                         opt_sp(aad, aad_len), opt_sp(purpose, purpose_len));
        return put_result(out, r);
    };
    return tier == CIPHERBIRD_SEALED_FORTRESS ? go(crypto::Fortress{}) : go(crypto::Flagship{});
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_sealed_open(
    int tier, const uint8_t* env, size_t env_len,
    const uint8_t* rsec, size_t rsec_len, const uint8_t* rpub, size_t rpub_len,
    const uint8_t* spub, size_t spub_len, const uint8_t* aad, size_t aad_len,
    const uint8_t* purpose, size_t purpose_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    auto go = [&](auto tag) {
        using P = decltype(tag);
        auto r = P::open(sp(env, env_len), sp(rsec, rsec_len), sp(rpub, rpub_len),
                         sp(spub, spub_len), opt_sp(aad, aad_len), opt_sp(purpose, purpose_len));
        return put_result(out, r);
    };
    return tier == CIPHERBIRD_SEALED_FORTRESS ? go(crypto::Fortress{}) : go(crypto::Flagship{});
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_sealed_inspect(const uint8_t* env, size_t env_len, CryptoSealedInfo* out) try {
    CL_OUT(out);
    auto info = crypto::Flagship::inspect(sp(env, env_len));
    if (info.is_err()) return fail_from(info.error().message);
    CryptoSealedInfo res{};
    res.ok = 1;
    res.version = info.value().version;
    res.suite = info.value().suite;
    res.streaming = info.value().streaming ? 1 : 0;
    std::memcpy(res.fingerprint, info.value().recipient_fingerprint.data(), 16);
    res.kem_ciphertext_len = info.value().kem_ciphertext_len;
    *out = res;
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_sealed_addressed_to(
    const uint8_t* env, size_t env_len, const uint8_t* rpub, size_t rpub_len) try {
    if (!crypto::Flagship::addressed_to(sp(env, env_len), sp(rpub, rpub_len)))
        return fail(CIPHERBIRD_E_VERIFY, "sealed: envelope not addressed to this recipient");
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_sealed_sealer_begin(
    int tier, const uint8_t* rpub, size_t rpub_len, const uint8_t* ssec, size_t ssec_len,
    const uint8_t* purpose, size_t purpose_len,
    CryptoSealedSealer* out) try {
    CL_OUT(out);
    auto impl = std::make_unique<cipherbird_sealed_sealer_s>();
    if (tier == CIPHERBIRD_SEALED_FORTRESS) {
        auto r = crypto::Fortress::StreamSealer::begin(sp(rpub, rpub_len), sp(ssec, ssec_len), opt_sp(purpose, purpose_len));
        if (r.is_err()) return fail_from(r.error().message);
        impl->fo.emplace(std::move(r.value()));
    } else {
        auto r = crypto::Flagship::StreamSealer::begin(sp(rpub, rpub_len), sp(ssec, ssec_len), opt_sp(purpose, purpose_len));
        if (r.is_err()) return fail_from(r.error().message);
        impl->fl.emplace(std::move(r.value()));
    }
    *out = impl.release();
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_sealed_sealer_preamble(CryptoSealedSealer h, CryptoBuffer* out) try {
    CL_OUT(out);
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "sealed: null sealer");
    if (h->fl) return put(out, h->fl->preamble());
    if (h->fo) return put(out, h->fo->preamble());
    return fail(CIPHERBIRD_E_STATE, "sealed: invalid sealer");
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_sealed_sealer_push(
    CryptoSealedSealer h, const uint8_t* chunk, size_t chunk_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "sealed: null sealer");
    if (h->fl) { auto r = h->fl->push(sp(chunk, chunk_len)); return put_result(out, r); }
    if (h->fo) { auto r = h->fo->push(sp(chunk, chunk_len)); return put_result(out, r); }
    return fail(CIPHERBIRD_E_STATE, "sealed: invalid sealer");
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_sealed_sealer_finalize(
    CryptoSealedSealer h, const uint8_t* last, size_t last_len, CryptoBuffer* out_trailer,
    CryptoBuffer* out) try {
    CL_OUT(out_trailer);
    CL_OUT(out);
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "sealed: null sealer");
    if (h->fl) {
        auto r = h->fl->finalize(opt_sp(last, last_len));
        if (r.is_err()) return fail_from(r.error().message);
        return put_finalized(out, out_trailer, r.value());
    }
    if (h->fo) {
        auto r = h->fo->finalize(opt_sp(last, last_len));
        if (r.is_err()) return fail_from(r.error().message);
        return put_finalized(out, out_trailer, r.value());
    }
    return fail(CIPHERBIRD_E_STATE, "sealed: invalid sealer");
} CL_STATUS

CRYPTO_API void cipherbird_sealed_sealer_free(CryptoSealedSealer h) {
    delete h;
}

CRYPTO_API CryptoStatus cipherbird_sealed_opener_begin(
    int tier, const uint8_t* preamble, size_t pre_len,
    const uint8_t* rsec, size_t rsec_len, const uint8_t* rpub, size_t rpub_len,
    const uint8_t* spub, size_t spub_len, const uint8_t* purpose, size_t purpose_len,
    CryptoSealedOpener* out) try {
    CL_OUT(out);
    auto impl = std::make_unique<cipherbird_sealed_opener_s>();
    if (tier == CIPHERBIRD_SEALED_FORTRESS) {
        auto r = crypto::Fortress::StreamOpener::begin(sp(preamble, pre_len), sp(rsec, rsec_len),
                    sp(rpub, rpub_len), sp(spub, spub_len), opt_sp(purpose, purpose_len));
        if (r.is_err()) return fail_from(r.error().message);
        impl->fo.emplace(std::move(r.value()));
    } else {
        auto r = crypto::Flagship::StreamOpener::begin(sp(preamble, pre_len), sp(rsec, rsec_len),
                    sp(rpub, rpub_len), sp(spub, spub_len), opt_sp(purpose, purpose_len));
        if (r.is_err()) return fail_from(r.error().message);
        impl->fl.emplace(std::move(r.value()));
    }
    *out = impl.release();
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_sealed_opener_pull(
    CryptoSealedOpener h, const uint8_t* ct, size_t ct_len, int* out_final,
    CryptoBuffer* out) try {
    CL_OUT(out_final);
    CL_OUT(out);
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "sealed: null opener");
    if (h->fl) { auto r = h->fl->pull(sp(ct, ct_len)); if (r.is_err()) return fail_from(r.error().message);
        const CryptoStatus st = put(out, r.value().plaintext); *out_final = r.value().final ? 1 : 0; return st; }
    if (h->fo) { auto r = h->fo->pull(sp(ct, ct_len)); if (r.is_err()) return fail_from(r.error().message);
        const CryptoStatus st = put(out, r.value().plaintext); *out_final = r.value().final ? 1 : 0; return st; }
    return fail(CIPHERBIRD_E_STATE, "sealed: invalid opener");
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_sealed_opener_finalize(
    CryptoSealedOpener h, const uint8_t* trailer, size_t trailer_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    if (!h) return fail(CIPHERBIRD_E_ARGUMENT, "sealed: null opener");
    if (h->fl) { auto r = h->fl->finalize(sp(trailer, trailer_len)); if (r.is_err()) return fail_from(r.error().message);
        return put(out, std::span<const uint8_t>{}); }
    if (h->fo) { auto r = h->fo->finalize(sp(trailer, trailer_len)); if (r.is_err()) return fail_from(r.error().message);
        return put(out, std::span<const uint8_t>{}); }
    return fail(CIPHERBIRD_E_STATE, "sealed: invalid opener");
} CL_STATUS

CRYPTO_API void cipherbird_sealed_opener_free(CryptoSealedOpener h) {
    delete h;
}

#else /* Suite requires OpenSSL + PQ, ABI-stable stubs otherwise */

static CryptoStatus sealed_unavailable() {
    return fail(CIPHERBIRD_E_UNAVAILABLE, "Suite requires OpenSSL + post-quantum support, not compiled in");
}

CRYPTO_API CryptoStatus cipherbird_sealed_generate_recipient(int, CryptoKeyPair* out) {
    CL_OUT(out); return sealed_unavailable(); }
CRYPTO_API CryptoStatus cipherbird_sealed_generate_sender(int, CryptoKeyPair* out) {
    CL_OUT(out); return sealed_unavailable(); }
CRYPTO_API CryptoStatus cipherbird_sealed_seal(int, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, size_t, CryptoBuffer* out) {
    CL_OUT(out); return sealed_unavailable(); }
CRYPTO_API CryptoStatus cipherbird_sealed_open(int, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, size_t, CryptoBuffer* out) {
    CL_OUT(out); return sealed_unavailable(); }
CRYPTO_API CryptoStatus cipherbird_sealed_inspect(const uint8_t*, size_t, CryptoSealedInfo* out) {
    CL_OUT(out); return sealed_unavailable(); }
CRYPTO_API CryptoStatus cipherbird_sealed_addressed_to(const uint8_t*, size_t, const uint8_t*, size_t) {
    return sealed_unavailable(); }
CRYPTO_API CryptoStatus cipherbird_sealed_sealer_begin(int, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, size_t, CryptoSealedSealer* out) {
    CL_OUT(out); return sealed_unavailable(); }
CRYPTO_API CryptoStatus cipherbird_sealed_sealer_preamble(CryptoSealedSealer, CryptoBuffer* out) {
    CL_OUT(out); return sealed_unavailable(); }
CRYPTO_API CryptoStatus cipherbird_sealed_sealer_push(CryptoSealedSealer, const uint8_t*, size_t, CryptoBuffer* out) {
    CL_OUT(out); return sealed_unavailable(); }
CRYPTO_API CryptoStatus cipherbird_sealed_sealer_finalize(CryptoSealedSealer, const uint8_t*, size_t, CryptoBuffer* t, CryptoBuffer* out) {
    CL_OUT(t); CL_OUT(out); return sealed_unavailable(); }
CRYPTO_API void cipherbird_sealed_sealer_free(CryptoSealedSealer) {}
CRYPTO_API CryptoStatus cipherbird_sealed_opener_begin(int, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, size_t, CryptoSealedOpener* out) {
    CL_OUT(out); return sealed_unavailable(); }
CRYPTO_API CryptoStatus cipherbird_sealed_opener_pull(CryptoSealedOpener, const uint8_t*, size_t, int* f, CryptoBuffer* out) {
    CL_OUT(f); CL_OUT(out); return sealed_unavailable(); }
CRYPTO_API CryptoStatus cipherbird_sealed_opener_finalize(CryptoSealedOpener, const uint8_t*, size_t, CryptoBuffer* out) {
    CL_OUT(out); return sealed_unavailable(); }
CRYPTO_API void cipherbird_sealed_opener_free(CryptoSealedOpener) {}
#endif /* CIPHERBIRD_HAS_OPENSSL && CIPHERBIRD_HAS_PQ */

}
#endif
