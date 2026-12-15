/*
 * MolecularVault: the layered max-assurance vault.
 */
#include "internal.hpp"

#ifdef CIPHERBIRD_HAS_SODIUM_CRYPTO
#include <cipherbird/molecular_vault.hpp>

extern "C" {

#if defined(CIPHERBIRD_HAS_OPENSSL) && defined(CIPHERBIRD_HAS_NATIVE_COMBINERS)
CRYPTO_API CryptoStatus cipherbird_molecular_seal(
    const uint8_t* plaintext, size_t pt_len,
    const char* passphrase,
    const uint8_t* aad, size_t aad_len,
    uint64_t ops, size_t mem,
    CryptoBuffer* out) try {
    CL_OUT(out);
    crypto::MolecularVault::KdfParams p;
    if (ops != 0) p.ops = ops;   /* 0 keeps the SENSITIVE default */
    if (mem != 0) p.mem = mem;
    auto r = crypto::MolecularVault::seal(
        sp(plaintext, pt_len), passphrase ? passphrase : "",
        opt_sp(aad, aad_len), p);
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_molecular_open(
    const uint8_t* envelope, size_t env_len,
    const char* passphrase,
    const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::MolecularVault::open(
        sp(envelope, env_len), passphrase ? passphrase : "",
        opt_sp(aad, aad_len));
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_molecular_seal_with_key(
    const uint8_t* plaintext, size_t pt_len,
    const uint8_t* master_key, size_t key_len,
    const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::MolecularVault::seal_with_key(
        sp(plaintext, pt_len), sp(master_key, key_len),
        opt_sp(aad, aad_len));
    return put_result(out, r);
} CL_STATUS

CRYPTO_API CryptoStatus cipherbird_molecular_open_with_key(
    const uint8_t* envelope, size_t env_len,
    const uint8_t* master_key, size_t key_len,
    const uint8_t* aad, size_t aad_len,
    CryptoBuffer* out) try {
    CL_OUT(out);
    auto r = crypto::MolecularVault::open_with_key(
        sp(envelope, env_len), sp(master_key, key_len),
        opt_sp(aad, aad_len));
    return put_result(out, r);
} CL_STATUS
#else /* stubs when the native combiners or GCM-SIV are unavailable */
static CryptoStatus molecular_unavailable() {
    return fail(CIPHERBIRD_E_UNAVAILABLE, kNotInProfile);
}
CRYPTO_API CryptoStatus cipherbird_molecular_seal(
    const uint8_t*, size_t, const char*, const uint8_t*, size_t, uint64_t, size_t,
    CryptoBuffer* out) {
    CL_OUT(out);
    return molecular_unavailable();
}
CRYPTO_API CryptoStatus cipherbird_molecular_open(
    const uint8_t*, size_t, const char*, const uint8_t*, size_t,
    CryptoBuffer* out) {
    CL_OUT(out);
    return molecular_unavailable();
}
CRYPTO_API CryptoStatus cipherbird_molecular_seal_with_key(
    const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, size_t,
    CryptoBuffer* out) {
    CL_OUT(out);
    return molecular_unavailable();
}
CRYPTO_API CryptoStatus cipherbird_molecular_open_with_key(
    const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, size_t,
    CryptoBuffer* out) {
    CL_OUT(out);
    return molecular_unavailable();
}
#endif /* CIPHERBIRD_HAS_OPENSSL */

}
#endif
