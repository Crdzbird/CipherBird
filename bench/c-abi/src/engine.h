/**
 * The CipherBird engine loaded at run time with dlopen, so the harness
 * measures exactly the library CIPHERBIRD_LIBRARY names. The function
 * table takes every type from bridge/cipherbird_c.h.
 */
#ifndef BENCH_C_ABI_ENGINE_H
#define BENCH_C_ABI_ENGINE_H

#include "cipherbird_c.h"

#define CB_FUNCTIONS(X) \
    X(init) X(version) X(last_error) X(buffer_free) X(keypair_free) X(kem_encaps_free) \
    X(sha256) X(sha512) X(blake2b_keyed) X(blake3) X(hmac_sha256) X(argon2id_derive) \
    X(xchacha20_encrypt) X(xchacha20_decrypt) X(aes256gcm_available) X(aes256gcm_encrypt) X(aes256gcm_decrypt) \
    X(ed25519_keygen) X(ed25519_sign) X(ed25519_verify) X(x25519_keygen) X(x25519_shared_secret) \
    X(p256_keygen) X(p256_sign) X(p256_verify) X(secp256k1_keygen) X(secp256k1_sign) X(secp256k1_verify) \
    X(ml_kem_keygen) X(ml_kem_encapsulate) X(ml_kem_decapsulate) \
    X(ml_dsa_keygen) X(ml_dsa_sign) X(ml_dsa_verify) \
    X(hybrid_kem_keygen) X(hybrid_kem_encapsulate) X(hybrid_kem_decapsulate) \
    X(bls_keygen) X(bls_sign) X(bls_verify)

#define CB_FIELD(name) __typeof__(&cipherbird_##name) name;
/** One pointer per C ABI function the harness calls. */
typedef struct {
    CB_FUNCTIONS(CB_FIELD)
} cb_engine;
#undef CB_FIELD

/** The loaded engine; valid after cb_load succeeds. */
extern cb_engine cb;

/** Opens path and resolves every function; exits with a message on failure. */
void cb_load(const char* path);

/** Exits with the engine's last error when status is not CIPHERBIRD_OK. */
void cb_ok(CryptoStatus status, const char* what);

#endif
