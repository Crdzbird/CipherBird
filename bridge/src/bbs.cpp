/*
 * BBS signatures: multi-message signatures with selective disclosure.
 */
#include "internal.hpp"

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
#include <cipherbird/bbs.hpp>

extern "C" {

#ifdef CIPHERBIRD_HAS_BLS
static std::vector<std::span<const uint8_t>>
bbs_msgs(const uint8_t* const* msgs, const size_t* lens, size_t count) {
    if (count != 0 && (!msgs || !lens))
        throw std::invalid_argument("invalid argument: NULL message arrays with a non-zero count");
    std::vector<std::span<const uint8_t>> out;
    out.reserve(count);
    for (size_t i = 0; i < count; ++i) out.push_back(sp(msgs[i], lens[i]));
    return out;
}
/* Scalar inputs (nym secrets, prover nyms): each must be 32 bytes, because
 * the scalar decoder reads exactly 32. */
static std::vector<std::span<const uint8_t>>
bbs_scalars(const uint8_t* const* items, const size_t* lens, size_t count) {
    auto out = bbs_msgs(items, lens, count);
    for (const auto& s : out)
        if (s.size() != 32) throw std::invalid_argument("invalid argument: BBS scalars must be 32 bytes");
    return out;
}
static std::span<const uint8_t> bbs_scalar(const uint8_t* p, size_t n) {
    if (n != 32) throw std::invalid_argument("invalid argument: BBS scalar must be 32 bytes");
    return sp(p, n);
}
/* Stores two results at once: both are allocated before either out-parameter
 * is written, so a failed allocation leaves both empty. */
static CryptoStatus put_two(CryptoBuffer* first, std::span<const uint8_t> a,
                            CryptoBuffer* second, std::span<const uint8_t> b) {
    auto both = to_cbuf_all<CryptoKeyPair>(a, b);
    *first = both.public_key;
    *second = both.secret_key;
    return succeed();
}
static std::vector<std::size_t>
bbs_indexes(const uint64_t* idx, size_t count) {
    std::vector<std::size_t> out;
    out.reserve(count);
    for (size_t i = 0; i < count; ++i) out.push_back(static_cast<std::size_t>(idx[i]));
    return out;
}
#endif

CRYPTO_API CryptoStatus cipherbird_bbs_keygen(
    const uint8_t* key_material, size_t km_len, const uint8_t* key_info, size_t ki_len,
    CryptoKeyPair* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_BLS
    auto r = crypto::Bbs::keygen(sp(key_material, km_len), sp(key_info, ki_len));
    return put_keypair(out, r);
#else
    (void)key_material; (void)km_len; (void)key_info; (void)ki_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_bbs_sk_to_pk(const uint8_t* sk, size_t sk_len, CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_BLS
    auto r = crypto::Bbs::sk_to_pk(sp(sk, sk_len));
    return put_result(out, r);
#else
    (void)sk; (void)sk_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_bbs_sign(
    const uint8_t* sk, size_t sk_len, const uint8_t* pk, size_t pk_len,
    const uint8_t* header, size_t header_len,
    const uint8_t* const* msgs, const size_t* msg_lens, size_t msg_count,
    CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_BLS
    auto r = crypto::Bbs::sign(sp(sk, sk_len), sp(pk, pk_len), sp(header, header_len),
                               bbs_msgs(msgs, msg_lens, msg_count));
    return put_result(out, r);
#else
    (void)sk;(void)sk_len;(void)pk;(void)pk_len;(void)header;(void)header_len;(void)msgs;(void)msg_lens;(void)msg_count;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_bbs_verify(
    const uint8_t* pk, size_t pk_len, const uint8_t* signature, size_t sig_len,
    const uint8_t* header, size_t header_len,
    const uint8_t* const* msgs, const size_t* msg_lens, size_t msg_count) try {
#ifdef CIPHERBIRD_HAS_BLS
    if (!crypto::Bbs::verify(sp(pk, pk_len), sp(signature, sig_len), sp(header, header_len),
                             bbs_msgs(msgs, msg_lens, msg_count)))
        return fail(CIPHERBIRD_E_VERIFY, "BBS: signature verification failed");
    return succeed();
#else
    (void)pk;(void)pk_len;(void)signature;(void)sig_len;(void)header;(void)header_len;(void)msgs;(void)msg_lens;(void)msg_count;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_bbs_proof_gen(
    const uint8_t* pk, size_t pk_len, const uint8_t* signature, size_t sig_len,
    const uint8_t* header, size_t header_len, const uint8_t* ph, size_t ph_len,
    const uint8_t* const* msgs, const size_t* msg_lens, size_t msg_count,
    const uint64_t* disclosed_indexes, size_t disclosed_count,
    CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_BLS
    auto r = crypto::Bbs::proof_gen(sp(pk, pk_len), sp(signature, sig_len),
                                    sp(header, header_len), sp(ph, ph_len),
                                    bbs_msgs(msgs, msg_lens, msg_count),
                                    bbs_indexes(disclosed_indexes, disclosed_count));
    return put_result(out, r);
#else
    (void)pk;(void)pk_len;(void)signature;(void)sig_len;(void)header;(void)header_len;(void)ph;(void)ph_len;
    (void)msgs;(void)msg_lens;(void)msg_count;(void)disclosed_indexes;(void)disclosed_count;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_bbs_proof_verify(
    const uint8_t* pk, size_t pk_len, const uint8_t* proof, size_t proof_len,
    const uint8_t* header, size_t header_len, const uint8_t* ph, size_t ph_len,
    const uint8_t* const* disclosed_msgs, const size_t* disclosed_lens, size_t disclosed_count,
    const uint64_t* disclosed_indexes, size_t indexes_count) try {
#ifdef CIPHERBIRD_HAS_BLS
    if (!crypto::Bbs::proof_verify(sp(pk, pk_len), sp(proof, proof_len),
                                   sp(header, header_len), sp(ph, ph_len),
                                   bbs_msgs(disclosed_msgs, disclosed_lens, disclosed_count),
                                   bbs_indexes(disclosed_indexes, indexes_count)))
        return fail(CIPHERBIRD_E_VERIFY, "BBS: proof verification failed");
    return succeed();
#else
    (void)pk;(void)pk_len;(void)proof;(void)proof_len;(void)header;(void)header_len;(void)ph;(void)ph_len;
    (void)disclosed_msgs;(void)disclosed_lens;(void)disclosed_count;(void)disclosed_indexes;(void)indexes_count;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

/* BBS pseudonyms + blind issuance */
CRYPTO_API CryptoStatus cipherbird_bbs_commit_with_nym(
    const uint8_t* const* committed_msgs, const size_t* committed_lens, size_t committed_count,
    const uint8_t* const* prover_nyms, const size_t* nym_lens, size_t nym_count,
    CryptoBuffer* secret_prover_blind,
    CryptoBuffer* out) try {
    CL_OUT(out);
    CL_OUT(secret_prover_blind);
#ifdef CIPHERBIRD_HAS_BLS
    auto r = crypto::Bbs::commit_with_nym(
        bbs_msgs(committed_msgs, committed_lens, committed_count),
        bbs_scalars(prover_nyms, nym_lens, nym_count), crypto::Bbs::API_ID_PSEUDONYM);
    return put_two(secret_prover_blind,
                   std::span<const uint8_t>(r.secret_prover_blind.data(), r.secret_prover_blind.size()),
                   out, std::span<const uint8_t>(r.commitment_with_proof));
#else
    (void)committed_msgs;(void)committed_lens;(void)committed_count;(void)prover_nyms;(void)nym_lens;(void)nym_count;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_bbs_blind_sign_with_nym(
    const uint8_t* sk, size_t sk_len, const uint8_t* pk, size_t pk_len,
    const uint8_t* commitment_with_proof, size_t commit_len,
    const uint8_t* header, size_t header_len,
    const uint8_t* const* msgs, const size_t* msg_lens, size_t msg_count,
    const uint8_t* signer_nym_entropy, size_t entropy_len, uint64_t length_nym_vector,
    CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_BLS
    auto sig = crypto::Bbs::blind_sign(sp(sk, sk_len), sp(pk, pk_len),
        sp(commitment_with_proof, commit_len), sp(header, header_len),
        bbs_msgs(msgs, msg_lens, msg_count), crypto::Bbs::API_ID_PSEUDONYM,
        sp(signer_nym_entropy, entropy_len), length_nym_vector);
    if (sig.empty()) return fail_from("BBS: invalid key, entropy or commitment");
    return put(out, sig);
#else
    (void)sk;(void)sk_len;(void)pk;(void)pk_len;(void)commitment_with_proof;(void)commit_len;(void)header;(void)header_len;
    (void)msgs;(void)msg_lens;(void)msg_count;(void)signer_nym_entropy;(void)entropy_len;(void)length_nym_vector;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_bbs_finalize_nym_secrets(
    const uint8_t* const* prover_nyms, const size_t* nym_lens, size_t nym_count,
    const uint8_t* signer_nym_entropy, size_t entropy_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_BLS
    auto secrets = crypto::Bbs::finalize_nym_secrets(
        bbs_scalars(prover_nyms, nym_lens, nym_count), bbs_scalar(signer_nym_entropy, entropy_len));
    std::vector<uint8_t> flat;
    for (const auto& s : secrets) flat.insert(flat.end(), s.begin(), s.end());
    CryptoBuffer made{};
    try {
        made = to_cbuf(std::span<const uint8_t>(flat));
    } catch (...) {
        sodium_memzero(flat.data(), flat.size());
        throw;
    }
    sodium_memzero(flat.data(), flat.size());
    *out = made;
    return succeed();
#else
    (void)prover_nyms;(void)nym_lens;(void)nym_count;(void)signer_nym_entropy;(void)entropy_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_bbs_calculate_pseudonym(
    const uint8_t* context_id, size_t ctx_len,
    const uint8_t* const* nym_secrets, const size_t* nym_lens, size_t nym_count,
    CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_BLS
    auto p = crypto::Bbs::calculate_pseudonym(sp(context_id, ctx_len),
        bbs_scalars(nym_secrets, nym_lens, nym_count), crypto::Bbs::API_ID_PSEUDONYM);
    return put(out, std::span<const uint8_t>(p.data(), p.size()));
#else
    (void)context_id;(void)ctx_len;(void)nym_secrets;(void)nym_lens;(void)nym_count;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_bbs_proof_gen_with_pseudonym(
    const uint8_t* pk, size_t pk_len, const uint8_t* signature, size_t sig_len,
    const uint8_t* header, size_t header_len, const uint8_t* ph, size_t ph_len,
    const uint8_t* context_id, size_t ctx_len,
    const uint8_t* const* signer_msgs, const size_t* signer_lens, size_t signer_count,
    const uint8_t* const* committed_msgs, const size_t* committed_lens, size_t committed_count,
    const uint8_t* secret_prover_blind, size_t spb_len,
    const uint8_t* const* nym_secrets, const size_t* nym_lens, size_t nym_count,
    const uint64_t* disclosed_signer_indexes, size_t disclosed_signer_count,
    const uint64_t* disclosed_committed_indexes, size_t disclosed_committed_count,
    CryptoBuffer* pseudonym_out,
    CryptoBuffer* out) try {
    CL_OUT(out);
    CL_OUT(pseudonym_out);
#ifdef CIPHERBIRD_HAS_BLS
    auto r = crypto::Bbs::proof_gen_with_pseudonym(sp(pk, pk_len), sp(signature, sig_len),
        sp(header, header_len), sp(ph, ph_len), sp(context_id, ctx_len),
        bbs_msgs(signer_msgs, signer_lens, signer_count),
        bbs_msgs(committed_msgs, committed_lens, committed_count),
        bbs_scalar(secret_prover_blind, spb_len), bbs_scalars(nym_secrets, nym_lens, nym_count),
        bbs_indexes(disclosed_signer_indexes, disclosed_signer_count),
        bbs_indexes(disclosed_committed_indexes, disclosed_committed_count),
        crypto::Bbs::API_ID_PSEUDONYM);
    if (r.is_err()) return fail_from(r.error().message);
    auto& [proof, pseudonym] = r.value();
    return put_two(pseudonym_out, std::span<const uint8_t>(pseudonym.data(), pseudonym.size()),
                   out, std::span<const uint8_t>(proof.data(), proof.size()));
#else
    (void)pk;(void)pk_len;(void)signature;(void)sig_len;(void)header;(void)header_len;(void)ph;(void)ph_len;
    (void)context_id;(void)ctx_len;(void)signer_msgs;(void)signer_lens;(void)signer_count;
    (void)committed_msgs;(void)committed_lens;(void)committed_count;(void)secret_prover_blind;(void)spb_len;
    (void)nym_secrets;(void)nym_lens;(void)nym_count;(void)disclosed_signer_indexes;(void)disclosed_signer_count;
    (void)disclosed_committed_indexes;(void)disclosed_committed_count;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_bbs_proof_verify_with_pseudonym(
    const uint8_t* pk, size_t pk_len, const uint8_t* proof, size_t proof_len,
    const uint8_t* header, size_t header_len, const uint8_t* ph, size_t ph_len,
    const uint8_t* context_id, size_t ctx_len, const uint8_t* pseudonym, size_t nym_len,
    uint64_t L, uint64_t length_nym_vector,
    const uint8_t* const* disclosed_msgs, const size_t* disclosed_lens, size_t disclosed_count,
    const uint64_t* disclosed_indexes, size_t indexes_count) try {
#ifdef CIPHERBIRD_HAS_BLS
    if (!crypto::Bbs::proof_verify_with_pseudonym(sp(pk, pk_len), sp(proof, proof_len),
            sp(header, header_len), sp(ph, ph_len), sp(context_id, ctx_len), sp(pseudonym, nym_len),
            static_cast<std::size_t>(L), static_cast<std::size_t>(length_nym_vector),
            bbs_msgs(disclosed_msgs, disclosed_lens, disclosed_count),
            bbs_indexes(disclosed_indexes, indexes_count), crypto::Bbs::API_ID_PSEUDONYM))
        return fail(CIPHERBIRD_E_VERIFY, "BBS: pseudonym proof verification failed");
    return succeed();
#else
    (void)pk;(void)pk_len;(void)proof;(void)proof_len;(void)header;(void)header_len;(void)ph;(void)ph_len;
    (void)context_id;(void)ctx_len;(void)pseudonym;(void)nym_len;(void)L;(void)length_nym_vector;
    (void)disclosed_msgs;(void)disclosed_lens;(void)disclosed_count;(void)disclosed_indexes;(void)indexes_count;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_bbs_blind_commit(
    const uint8_t* const* committed_msgs, const size_t* committed_lens, size_t committed_count,
    CryptoBuffer* secret_prover_blind,
    CryptoBuffer* out) try {
    CL_OUT(out);
    CL_OUT(secret_prover_blind);
#ifdef CIPHERBIRD_HAS_BLS
    auto r = crypto::Bbs::blind_commit(
        bbs_msgs(committed_msgs, committed_lens, committed_count), crypto::Bbs::API_ID_BLIND);
    return put_two(secret_prover_blind,
                   std::span<const uint8_t>(r.secret_prover_blind.data(), r.secret_prover_blind.size()),
                   out, std::span<const uint8_t>(r.commitment_with_proof));
#else
    (void)committed_msgs;(void)committed_lens;(void)committed_count;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_bbs_blind_sign(
    const uint8_t* sk, size_t sk_len, const uint8_t* pk, size_t pk_len,
    const uint8_t* commitment_with_proof, size_t commit_len,
    const uint8_t* header, size_t header_len,
    const uint8_t* const* msgs, const size_t* msg_lens, size_t msg_count,
    CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_BLS
    auto sig = crypto::Bbs::blind_sign(sp(sk, sk_len), sp(pk, pk_len),
        sp(commitment_with_proof, commit_len), sp(header, header_len),
        bbs_msgs(msgs, msg_lens, msg_count), crypto::Bbs::API_ID_BLIND);
    if (sig.empty()) return fail_from("BBS: invalid key, entropy or commitment");
    return put(out, sig);
#else
    (void)sk;(void)sk_len;(void)pk;(void)pk_len;(void)commitment_with_proof;(void)commit_len;
    (void)header;(void)header_len;(void)msgs;(void)msg_lens;(void)msg_count;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_bbs_verify_blind_sign(
    const uint8_t* pk, size_t pk_len, const uint8_t* signature, size_t sig_len,
    const uint8_t* header, size_t header_len,
    const uint8_t* const* msgs, const size_t* msg_lens, size_t msg_count,
    const uint8_t* const* committed_msgs, const size_t* committed_lens, size_t committed_count,
    const uint8_t* secret_prover_blind, size_t spb_len) try {
#ifdef CIPHERBIRD_HAS_BLS
    if (!crypto::Bbs::verify_blind_sign(sp(pk, pk_len), sp(signature, sig_len),
            sp(header, header_len), bbs_msgs(msgs, msg_lens, msg_count),
            bbs_msgs(committed_msgs, committed_lens, committed_count),
            bbs_scalar(secret_prover_blind, spb_len), crypto::Bbs::API_ID_BLIND))
        return fail(CIPHERBIRD_E_VERIFY, "BBS: blind signature verification failed");
    return succeed();
#else
    (void)pk;(void)pk_len;(void)signature;(void)sig_len;(void)header;(void)header_len;
    (void)msgs;(void)msg_lens;(void)msg_count;(void)committed_msgs;(void)committed_lens;(void)committed_count;
    (void)secret_prover_blind;(void)spb_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_bbs_hash_to_scalar(
    const uint8_t* msg, size_t msg_len, const uint8_t* dst, size_t dst_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_BLS
    auto s = crypto::Bbs::hash_to_scalar_bytes(sp(msg, msg_len), sp(dst, dst_len));
    return put(out, std::span<const uint8_t>(s.data(), s.size()));
#else
    (void)msg;(void)msg_len;(void)dst;(void)dst_len;
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_bbs_random_scalar(CryptoBuffer* out) try {
    CL_OUT(out);
#ifdef CIPHERBIRD_HAS_BLS
    auto s = crypto::Bbs::random_scalar_bytes();
    return put(out, std::span<const uint8_t>(s.data(), s.size()));
#else
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
#endif
} CL_STATUS

}
#endif
