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
    std::vector<std::span<const uint8_t>> out;
    out.reserve(count);
    for (size_t i = 0; i < count; ++i) out.push_back(sp(msgs[i], lens[i]));
    return out;
}
static std::vector<std::size_t>
bbs_indexes(const uint64_t* idx, size_t count) {
    std::vector<std::size_t> out;
    out.reserve(count);
    for (size_t i = 0; i < count; ++i) out.push_back(static_cast<std::size_t>(idx[i]));
    return out;
}
#endif

CRYPTO_API CryptoKeyPair cipherbird_bbs_keygen(
    const uint8_t* key_material, size_t km_len, const uint8_t* key_info, size_t ki_len) try {
#ifdef CIPHERBIRD_HAS_BLS
    auto r = crypto::Bbs::keygen(sp(key_material, km_len), sp(key_info, ki_len));
    if (r.is_err()) return CryptoKeyPair{};
    return { to_cbuf(r.value().public_key), to_cbuf(r.value().secret_key) };
#else
    (void)key_material; (void)km_len; (void)key_info; (void)ki_len;
    return CryptoKeyPair{};
#endif
} CL_FAIL_KP

CRYPTO_API CryptoBufferResult cipherbird_bbs_sk_to_pk(const uint8_t* sk, size_t sk_len) try {
#ifdef CIPHERBIRD_HAS_BLS
    auto r = crypto::Bbs::sk_to_pk(sp(sk, sk_len));
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
#else
    (void)sk; (void)sk_len;
    return err_buf("BBS not enabled (build with -DCIPHERBIRD_BLS=ON)");
#endif
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_bbs_sign(
    const uint8_t* sk, size_t sk_len, const uint8_t* pk, size_t pk_len,
    const uint8_t* header, size_t header_len,
    const uint8_t* const* msgs, const size_t* msg_lens, size_t msg_count) try {
#ifdef CIPHERBIRD_HAS_BLS
    auto r = crypto::Bbs::sign(sp(sk, sk_len), sp(pk, pk_len), sp(header, header_len),
                               bbs_msgs(msgs, msg_lens, msg_count));
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
#else
    (void)sk;(void)sk_len;(void)pk;(void)pk_len;(void)header;(void)header_len;(void)msgs;(void)msg_lens;(void)msg_count;
    return err_buf("BBS not enabled");
#endif
} CL_FAIL_BUFRES

CRYPTO_API int cipherbird_bbs_verify(
    const uint8_t* pk, size_t pk_len, const uint8_t* signature, size_t sig_len,
    const uint8_t* header, size_t header_len,
    const uint8_t* const* msgs, const size_t* msg_lens, size_t msg_count) try {
#ifdef CIPHERBIRD_HAS_BLS
    return crypto::Bbs::verify(sp(pk, pk_len), sp(signature, sig_len), sp(header, header_len),
                               bbs_msgs(msgs, msg_lens, msg_count)) ? 1 : 0;
#else
    (void)pk;(void)pk_len;(void)signature;(void)sig_len;(void)header;(void)header_len;(void)msgs;(void)msg_lens;(void)msg_count;
    return 0;
#endif
} CL_FAIL_INT

CRYPTO_API CryptoBufferResult cipherbird_bbs_proof_gen(
    const uint8_t* pk, size_t pk_len, const uint8_t* signature, size_t sig_len,
    const uint8_t* header, size_t header_len, const uint8_t* ph, size_t ph_len,
    const uint8_t* const* msgs, const size_t* msg_lens, size_t msg_count,
    const uint64_t* disclosed_indexes, size_t disclosed_count) try {
#ifdef CIPHERBIRD_HAS_BLS
    auto r = crypto::Bbs::proof_gen(sp(pk, pk_len), sp(signature, sig_len),
                                    sp(header, header_len), sp(ph, ph_len),
                                    bbs_msgs(msgs, msg_lens, msg_count),
                                    bbs_indexes(disclosed_indexes, disclosed_count));
    if (r.is_err()) return err_buf(r.error().message);
    return ok_buf(r.value());
#else
    (void)pk;(void)pk_len;(void)signature;(void)sig_len;(void)header;(void)header_len;(void)ph;(void)ph_len;
    (void)msgs;(void)msg_lens;(void)msg_count;(void)disclosed_indexes;(void)disclosed_count;
    return err_buf("BBS not enabled");
#endif
} CL_FAIL_BUFRES

CRYPTO_API int cipherbird_bbs_proof_verify(
    const uint8_t* pk, size_t pk_len, const uint8_t* proof, size_t proof_len,
    const uint8_t* header, size_t header_len, const uint8_t* ph, size_t ph_len,
    const uint8_t* const* disclosed_msgs, const size_t* disclosed_lens, size_t disclosed_count,
    const uint64_t* disclosed_indexes, size_t indexes_count) try {
#ifdef CIPHERBIRD_HAS_BLS
    return crypto::Bbs::proof_verify(sp(pk, pk_len), sp(proof, proof_len),
                                     sp(header, header_len), sp(ph, ph_len),
                                     bbs_msgs(disclosed_msgs, disclosed_lens, disclosed_count),
                                     bbs_indexes(disclosed_indexes, indexes_count)) ? 1 : 0;
#else
    (void)pk;(void)pk_len;(void)proof;(void)proof_len;(void)header;(void)header_len;(void)ph;(void)ph_len;
    (void)disclosed_msgs;(void)disclosed_lens;(void)disclosed_count;(void)disclosed_indexes;(void)indexes_count;
    return 0;
#endif
} CL_FAIL_INT

// ── BBS pseudonyms + blind issuance ──────────────────────────────────────────
CRYPTO_API CryptoBufferResult cipherbird_bbs_commit_with_nym(
    const uint8_t* const* committed_msgs, const size_t* committed_lens, size_t committed_count,
    const uint8_t* const* prover_nyms, const size_t* nym_lens, size_t nym_count,
    CryptoBuffer* secret_prover_blind) try {
#ifdef CIPHERBIRD_HAS_BLS
    auto r = crypto::Bbs::commit_with_nym(
        bbs_msgs(committed_msgs, committed_lens, committed_count),
        bbs_msgs(prover_nyms, nym_lens, nym_count), crypto::Bbs::API_ID_PSEUDONYM);
    if (secret_prover_blind)
        *secret_prover_blind = to_cbuf(std::span<const uint8_t>(r.secret_prover_blind.data(), r.secret_prover_blind.size()));
    return { to_cbuf(std::span<const uint8_t>(r.commitment_with_proof)), nullptr };
#else
    (void)committed_msgs;(void)committed_lens;(void)committed_count;(void)prover_nyms;(void)nym_lens;(void)nym_count;
    if (secret_prover_blind) *secret_prover_blind = { nullptr, 0 };
    return err_buf("BBS not enabled");
#endif
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_bbs_blind_sign_with_nym(
    const uint8_t* sk, size_t sk_len, const uint8_t* pk, size_t pk_len,
    const uint8_t* commitment_with_proof, size_t commit_len,
    const uint8_t* header, size_t header_len,
    const uint8_t* const* msgs, const size_t* msg_lens, size_t msg_count,
    const uint8_t* signer_nym_entropy, size_t entropy_len, uint64_t length_nym_vector) try {
#ifdef CIPHERBIRD_HAS_BLS
    auto sig = crypto::Bbs::blind_sign(sp(sk, sk_len), sp(pk, pk_len),
        sp(commitment_with_proof, commit_len), sp(header, header_len),
        bbs_msgs(msgs, msg_lens, msg_count), crypto::Bbs::API_ID_PSEUDONYM,
        sp(signer_nym_entropy, entropy_len), length_nym_vector);
    if (sig.empty()) return err_buf("BBS: invalid key, entropy or commitment");
    return { to_cbuf(std::span<const uint8_t>(sig)), nullptr };
#else
    (void)sk;(void)sk_len;(void)pk;(void)pk_len;(void)commitment_with_proof;(void)commit_len;(void)header;(void)header_len;
    (void)msgs;(void)msg_lens;(void)msg_count;(void)signer_nym_entropy;(void)entropy_len;(void)length_nym_vector;
    return err_buf("BBS not enabled");
#endif
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_bbs_finalize_nym_secrets(
    const uint8_t* const* prover_nyms, const size_t* nym_lens, size_t nym_count,
    const uint8_t* signer_nym_entropy, size_t entropy_len) try {
#ifdef CIPHERBIRD_HAS_BLS
    auto secrets = crypto::Bbs::finalize_nym_secrets(
        bbs_msgs(prover_nyms, nym_lens, nym_count), sp(signer_nym_entropy, entropy_len));
    std::vector<uint8_t> flat;
    for (const auto& s : secrets) flat.insert(flat.end(), s.begin(), s.end());
    CryptoBufferResult out{ to_cbuf(std::span<const uint8_t>(flat)), nullptr };
    sodium_memzero(flat.data(), flat.size());
    return out;
#else
    (void)prover_nyms;(void)nym_lens;(void)nym_count;(void)signer_nym_entropy;(void)entropy_len;
    return err_buf("BBS not enabled");
#endif
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_bbs_calculate_pseudonym(
    const uint8_t* context_id, size_t ctx_len,
    const uint8_t* const* nym_secrets, const size_t* nym_lens, size_t nym_count) try {
#ifdef CIPHERBIRD_HAS_BLS
    auto p = crypto::Bbs::calculate_pseudonym(sp(context_id, ctx_len),
        bbs_msgs(nym_secrets, nym_lens, nym_count), crypto::Bbs::API_ID_PSEUDONYM);
    return { to_cbuf(std::span<const uint8_t>(p.data(), p.size())), nullptr };
#else
    (void)context_id;(void)ctx_len;(void)nym_secrets;(void)nym_lens;(void)nym_count;
    return err_buf("BBS not enabled");
#endif
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_bbs_proof_gen_with_pseudonym(
    const uint8_t* pk, size_t pk_len, const uint8_t* signature, size_t sig_len,
    const uint8_t* header, size_t header_len, const uint8_t* ph, size_t ph_len,
    const uint8_t* context_id, size_t ctx_len,
    const uint8_t* const* signer_msgs, const size_t* signer_lens, size_t signer_count,
    const uint8_t* const* committed_msgs, const size_t* committed_lens, size_t committed_count,
    const uint8_t* secret_prover_blind, size_t spb_len,
    const uint8_t* const* nym_secrets, const size_t* nym_lens, size_t nym_count,
    const uint64_t* disclosed_signer_indexes, size_t disclosed_signer_count,
    const uint64_t* disclosed_committed_indexes, size_t disclosed_committed_count,
    CryptoBuffer* pseudonym_out) try {
#ifdef CIPHERBIRD_HAS_BLS
    auto r = crypto::Bbs::proof_gen_with_pseudonym(sp(pk, pk_len), sp(signature, sig_len),
        sp(header, header_len), sp(ph, ph_len), sp(context_id, ctx_len),
        bbs_msgs(signer_msgs, signer_lens, signer_count),
        bbs_msgs(committed_msgs, committed_lens, committed_count),
        sp(secret_prover_blind, spb_len), bbs_msgs(nym_secrets, nym_lens, nym_count),
        bbs_indexes(disclosed_signer_indexes, disclosed_signer_count),
        bbs_indexes(disclosed_committed_indexes, disclosed_committed_count),
        crypto::Bbs::API_ID_PSEUDONYM);
    if (r.is_err()) { if (pseudonym_out) *pseudonym_out = { nullptr, 0 }; return err_buf(r.error().message); }
    auto& [proof, pseudonym] = r.value();
    if (pseudonym_out) *pseudonym_out = to_cbuf(std::span<const uint8_t>(pseudonym.data(), pseudonym.size()));
    return ok_buf(proof);
#else
    (void)pk;(void)pk_len;(void)signature;(void)sig_len;(void)header;(void)header_len;(void)ph;(void)ph_len;
    (void)context_id;(void)ctx_len;(void)signer_msgs;(void)signer_lens;(void)signer_count;
    (void)committed_msgs;(void)committed_lens;(void)committed_count;(void)secret_prover_blind;(void)spb_len;
    (void)nym_secrets;(void)nym_lens;(void)nym_count;(void)disclosed_signer_indexes;(void)disclosed_signer_count;
    (void)disclosed_committed_indexes;(void)disclosed_committed_count;
    if (pseudonym_out) *pseudonym_out = { nullptr, 0 };
    return err_buf("BBS not enabled");
#endif
} CL_FAIL_BUFRES

CRYPTO_API int cipherbird_bbs_proof_verify_with_pseudonym(
    const uint8_t* pk, size_t pk_len, const uint8_t* proof, size_t proof_len,
    const uint8_t* header, size_t header_len, const uint8_t* ph, size_t ph_len,
    const uint8_t* context_id, size_t ctx_len, const uint8_t* pseudonym, size_t nym_len,
    uint64_t L, uint64_t length_nym_vector,
    const uint8_t* const* disclosed_msgs, const size_t* disclosed_lens, size_t disclosed_count,
    const uint64_t* disclosed_indexes, size_t indexes_count) try {
#ifdef CIPHERBIRD_HAS_BLS
    return crypto::Bbs::proof_verify_with_pseudonym(sp(pk, pk_len), sp(proof, proof_len),
        sp(header, header_len), sp(ph, ph_len), sp(context_id, ctx_len), sp(pseudonym, nym_len),
        static_cast<std::size_t>(L), static_cast<std::size_t>(length_nym_vector),
        bbs_msgs(disclosed_msgs, disclosed_lens, disclosed_count),
        bbs_indexes(disclosed_indexes, indexes_count), crypto::Bbs::API_ID_PSEUDONYM) ? 1 : 0;
#else
    (void)pk;(void)pk_len;(void)proof;(void)proof_len;(void)header;(void)header_len;(void)ph;(void)ph_len;
    (void)context_id;(void)ctx_len;(void)pseudonym;(void)nym_len;(void)L;(void)length_nym_vector;
    (void)disclosed_msgs;(void)disclosed_lens;(void)disclosed_count;(void)disclosed_indexes;(void)indexes_count;
    return 0;
#endif
} CL_FAIL_INT

CRYPTO_API CryptoBufferResult cipherbird_bbs_blind_commit(
    const uint8_t* const* committed_msgs, const size_t* committed_lens, size_t committed_count,
    CryptoBuffer* secret_prover_blind) try {
#ifdef CIPHERBIRD_HAS_BLS
    auto r = crypto::Bbs::blind_commit(
        bbs_msgs(committed_msgs, committed_lens, committed_count), crypto::Bbs::API_ID_BLIND);
    if (secret_prover_blind)
        *secret_prover_blind = to_cbuf(std::span<const uint8_t>(r.secret_prover_blind.data(), r.secret_prover_blind.size()));
    return { to_cbuf(std::span<const uint8_t>(r.commitment_with_proof)), nullptr };
#else
    (void)committed_msgs;(void)committed_lens;(void)committed_count;
    if (secret_prover_blind) *secret_prover_blind = { nullptr, 0 };
    return err_buf("BBS not enabled");
#endif
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_bbs_blind_sign(
    const uint8_t* sk, size_t sk_len, const uint8_t* pk, size_t pk_len,
    const uint8_t* commitment_with_proof, size_t commit_len,
    const uint8_t* header, size_t header_len,
    const uint8_t* const* msgs, const size_t* msg_lens, size_t msg_count) try {
#ifdef CIPHERBIRD_HAS_BLS
    auto sig = crypto::Bbs::blind_sign(sp(sk, sk_len), sp(pk, pk_len),
        sp(commitment_with_proof, commit_len), sp(header, header_len),
        bbs_msgs(msgs, msg_lens, msg_count), crypto::Bbs::API_ID_BLIND);
    if (sig.empty()) return err_buf("BBS: invalid key, entropy or commitment");
    return { to_cbuf(std::span<const uint8_t>(sig)), nullptr };
#else
    (void)sk;(void)sk_len;(void)pk;(void)pk_len;(void)commitment_with_proof;(void)commit_len;
    (void)header;(void)header_len;(void)msgs;(void)msg_lens;(void)msg_count;
    return err_buf("BBS not enabled");
#endif
} CL_FAIL_BUFRES

CRYPTO_API int cipherbird_bbs_verify_blind_sign(
    const uint8_t* pk, size_t pk_len, const uint8_t* signature, size_t sig_len,
    const uint8_t* header, size_t header_len,
    const uint8_t* const* msgs, const size_t* msg_lens, size_t msg_count,
    const uint8_t* const* committed_msgs, const size_t* committed_lens, size_t committed_count,
    const uint8_t* secret_prover_blind, size_t spb_len) try {
#ifdef CIPHERBIRD_HAS_BLS
    return crypto::Bbs::verify_blind_sign(sp(pk, pk_len), sp(signature, sig_len),
        sp(header, header_len), bbs_msgs(msgs, msg_lens, msg_count),
        bbs_msgs(committed_msgs, committed_lens, committed_count),
        sp(secret_prover_blind, spb_len), crypto::Bbs::API_ID_BLIND) ? 1 : 0;
#else
    (void)pk;(void)pk_len;(void)signature;(void)sig_len;(void)header;(void)header_len;
    (void)msgs;(void)msg_lens;(void)msg_count;(void)committed_msgs;(void)committed_lens;(void)committed_count;
    (void)secret_prover_blind;(void)spb_len;
    return 0;
#endif
} CL_FAIL_INT

CRYPTO_API CryptoBufferResult cipherbird_bbs_hash_to_scalar(
    const uint8_t* msg, size_t msg_len, const uint8_t* dst, size_t dst_len) try {
#ifdef CIPHERBIRD_HAS_BLS
    auto s = crypto::Bbs::hash_to_scalar_bytes(sp(msg, msg_len), sp(dst, dst_len));
    return { to_cbuf(std::span<const uint8_t>(s.data(), s.size())), nullptr };
#else
    (void)msg;(void)msg_len;(void)dst;(void)dst_len;
    return err_buf("BBS not enabled");
#endif
} CL_FAIL_BUFRES

CRYPTO_API CryptoBufferResult cipherbird_bbs_random_scalar(void) try {
#ifdef CIPHERBIRD_HAS_BLS
    auto s = crypto::Bbs::random_scalar_bytes();
    return { to_cbuf(std::span<const uint8_t>(s.data(), s.size())), nullptr };
#else
    return err_buf("BBS not enabled");
#endif
} CL_FAIL_BUFRES

}
#endif
