/*
 * FROST(Ed25519, SHA-512): RFC 9591 threshold signatures.
 */
#include "internal.hpp"

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
#include <cipherbird/frost.hpp>

extern "C" {

/* Rebuild the commitment list from the three parallel wire arrays. */
static std::vector<crypto::Frost::Commitment>
frost_commitments(const uint16_t* ids, const uint8_t* hidings,
                  const uint8_t* bindings, size_t count) {
    if (count != 0 && (!ids || !hidings || !bindings))
        throw std::invalid_argument("invalid argument: NULL commitment arrays with a non-zero count");
    std::vector<crypto::Frost::Commitment> cs;
    cs.reserve(count);
    for (size_t i = 0; i < count; ++i)
        cs.push_back(crypto::Frost::Commitment{
            ids[i],
            crypto::SecureBuffer(hidings + i * 32, 32),
            crypto::SecureBuffer(bindings + i * 32, 32) });
    return cs;
}

CRYPTO_API void cipherbird_frost_keygen_free(CryptoFrostKeyGen* kg) {
    if (!kg) return;
    cipherbird_buffer_free(&kg->group_public_key);
    cipherbird_buffer_free(&kg->secret_shares);
    cipherbird_buffer_free(&kg->public_shares);
    kg->count = 0;
}

CRYPTO_API void cipherbird_frost_commit_free(CryptoFrostCommit* c) {
    if (!c) return;
    cipherbird_buffer_free(&c->hiding_nonce);
    cipherbird_buffer_free(&c->binding_nonce);
    cipherbird_buffer_free(&c->hiding_commit);
    cipherbird_buffer_free(&c->binding_commit);
}

CRYPTO_API CryptoStatus cipherbird_frost_keygen(uint16_t n, uint16_t t, CryptoFrostKeyGen* out) try {
    CL_OUT(out);
    auto r = crypto::Frost::keygen(n, t);
    if (r.is_err()) return fail_from(r.error().message);
    auto& kg = r.value();
    const size_t cnt = kg.shares.size();
    crypto::SecureBuffer secs(cnt * 32), pubs(cnt * 32);
    for (size_t i = 0; i < cnt; ++i) {
        std::memcpy(secs.data() + i * 32, kg.shares[i].secret.data(), 32);
        std::memcpy(pubs.data() + i * 32, kg.public_shares[i].data(), 32);
    }
    struct Bufs { CryptoBuffer gpk, secs, pubs; };
    auto made = to_cbuf_all<Bufs>(kg.group_public_key, secs, pubs);
    *out = CryptoFrostKeyGen{ made.gpk, made.secs, made.pubs, cnt };
    return succeed();
} CL_STATUS

static CryptoStatus frost_commit_result(
    CryptoFrostCommit* out,
    crypto::Result<std::pair<crypto::Frost::Nonces, crypto::Frost::Commitment>>&& r) {
    if (r.is_err()) return fail_from(r.error().message);
    auto& [nonces, commit] = r.value();
    return put_all(out, nonces.hiding, nonces.binding, commit.hiding, commit.binding);
}

CRYPTO_API CryptoStatus cipherbird_frost_commit(
    const uint8_t* share_secret, size_t sk_len, uint16_t identifier,
    CryptoFrostCommit* out) try {
    CL_OUT(out);
    crypto::Frost::SignerShare share{ identifier,
        sbuf(share_secret, sk_len) };
    return frost_commit_result(out, crypto::Frost::commit(share));
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_frost_commit_with_nonces(
    uint16_t identifier,
    const uint8_t* hiding_nonce, size_t hn_len,
    const uint8_t* binding_nonce, size_t bn_len,
    CryptoFrostCommit* out) try {
    CL_OUT(out);
    return frost_commit_result(out, crypto::Frost::commit_with_nonces(
        identifier,
        sbuf(hiding_nonce, hn_len),
        sbuf(binding_nonce, bn_len)));
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_frost_sign(
    uint16_t identifier,
    const uint8_t* share_secret, size_t sk_len,
    const uint8_t* group_public_key, size_t gpk_len,
    const uint8_t* hiding_nonce, size_t hn_len,
    const uint8_t* binding_nonce, size_t bn_len,
    const uint8_t* msg, size_t msg_len,
    const uint16_t* ids,
    const uint8_t* hiding_commits,
    const uint8_t* binding_commits,
    size_t count,
    CryptoBuffer* out) try {
    CL_OUT(out);
    crypto::Frost::SignerShare share{ identifier,
        sbuf(share_secret, sk_len) };
    crypto::Frost::Nonces nonces{
        sbuf(hiding_nonce, hn_len),
        sbuf(binding_nonce, bn_len) };
    auto cs = frost_commitments(ids, hiding_commits, binding_commits, count);
    auto r = crypto::Frost::sign(share, sp(group_public_key, gpk_len),
                                 nonces, sp(msg, msg_len), cs);
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_frost_aggregate(
    const uint8_t* group_public_key, size_t gpk_len,
    const uint8_t* msg, size_t msg_len,
    const uint16_t* ids,
    const uint8_t* hiding_commits,
    const uint8_t* binding_commits,
    size_t count,
    const uint8_t* sig_shares,
    CryptoBuffer* out) try {
    CL_OUT(out);
    auto cs = frost_commitments(ids, hiding_commits, binding_commits, count);
    std::vector<crypto::SecureBuffer> shares;
    shares.reserve(count);
    for (size_t i = 0; i < count; ++i)
        shares.emplace_back(sig_shares + i * 32, 32);
    auto r = crypto::Frost::aggregate(sp(group_public_key, gpk_len),
                                      sp(msg, msg_len), cs, shares);
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_frost_verify(
    const uint8_t* msg, size_t msg_len,
    const uint8_t* sig, size_t sig_len,
    const uint8_t* group_public_key, size_t gpk_len) try {
    if (!crypto::Frost::verify(sp(msg, msg_len), sp(sig, sig_len),
                               sp(group_public_key, gpk_len)))
        return fail(CIPHERBIRD_E_VERIFY, "FROST: signature verification failed");
    return succeed();
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_frost_verify_share(
    uint16_t identifier,
    const uint8_t* public_share, size_t ps_len,
    const uint8_t* sig_share, size_t ss_len,
    const uint8_t* commit_hiding, size_t ch_len,
    const uint8_t* commit_binding, size_t cb_len,
    const uint8_t* group_public_key, size_t gpk_len,
    const uint8_t* msg, size_t msg_len,
    const uint16_t* ids,
    const uint8_t* hiding_commits,
    const uint8_t* binding_commits,
    size_t count) try {
    crypto::Frost::Commitment commitment{
        identifier,
        sbuf(commit_hiding, ch_len),
        sbuf(commit_binding, cb_len) };
    auto cs = frost_commitments(ids, hiding_commits, binding_commits, count);
    auto r = crypto::Frost::verify_share(
        identifier, sp(public_share, ps_len), sp(sig_share, ss_len),
        commitment, sp(group_public_key, gpk_len), sp(msg, msg_len), cs);
    if (r.is_err()) return fail_from(r.error().message);
    if (!r.value()) return fail(CIPHERBIRD_E_VERIFY, "FROST: share verification failed");
    return succeed();
} CL_STATUS

}
#endif
