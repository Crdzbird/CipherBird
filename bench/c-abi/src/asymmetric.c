/** C ABI cases: Ed25519, X25519, P-256, secp256k1 and BLS12-381. */
#include <stdlib.h>
#include <string.h>

#include "cases.h"

/** A key pair, a message (or digest) and a signature over it, made once per algorithm. */
typedef struct {
    CryptoKeyPair kp;
    CryptoKeyPair peer;
    uint8_t* msg;
    CryptoBuffer sig;
} keys;

static keys* make_keys(CryptoStatus (*keygen)(CryptoKeyPair*), size_t msg_len, const char* what) {
    keys* k = calloc(1, sizeof *k);
    require(k != NULL, "allocating a case");
    cb_ok(keygen(&k->kp), what);
    k->msg = random_bytes(msg_len);
    return k;
}

#define KEYGEN_BODY(name, fn)                             \
    static void name(void* p, uint64_t n) {               \
        (void)p;                                          \
        for (uint64_t i = 0; i < n; ++i) {                \
            CryptoKeyPair out;                            \
            cb_ok(fn(&out), #name);                       \
            bench_sink ^= out.public_key.data[0];         \
            cb.keypair_free(&out);                        \
        }                                                 \
    }

#define BUFFER_BODY(name, call)                           \
    static void name(void* p, uint64_t n) {               \
        keys* k = p;                                      \
        for (uint64_t i = 0; i < n; ++i) {                \
            CryptoBuffer out;                             \
            cb_ok(call, #name);                           \
            take(&out);                                   \
        }                                                 \
    }

#define VERIFY_BODY(name, call)                           \
    static void name(void* p, uint64_t n) {               \
        keys* k = p;                                      \
        for (uint64_t i = 0; i < n; ++i) cb_ok(call, #name); \
    }

KEYGEN_BODY(ed25519_keygen, cb.ed25519_keygen)
BUFFER_BODY(ed25519_sign, cb.ed25519_sign(k->msg, 64, k->kp.secret_key.data, k->kp.secret_key.len, &out))
VERIFY_BODY(ed25519_verify, cb.ed25519_verify(k->msg, 64, k->sig.data, k->sig.len, k->kp.public_key.data, k->kp.public_key.len))
BUFFER_BODY(x25519, cb.x25519_shared_secret(k->kp.secret_key.data, 32, k->peer.public_key.data, 32, &out))
BUFFER_BODY(p256_sign, cb.p256_sign(k->kp.secret_key.data, 32, k->msg, 64, &out))
VERIFY_BODY(p256_verify, cb.p256_verify(k->kp.public_key.data, k->kp.public_key.len, k->msg, 64, k->sig.data, k->sig.len))
BUFFER_BODY(secp256k1_sign, cb.secp256k1_sign(k->msg, k->kp.secret_key.data, 32, &out))
BUFFER_BODY(bls_sign, cb.bls_sign(k->msg, 64, k->kp.secret_key.data, k->kp.secret_key.len, &out))
VERIFY_BODY(bls_verify, cb.bls_verify(k->msg, 64, k->sig.data, k->sig.len, k->kp.public_key.data, k->kp.public_key.len))

void add_asymmetric_cases(void) {
    keys* ed = make_keys(cb.ed25519_keygen, 64, "c-abi ed25519 keygen");
    cb_ok(cb.ed25519_sign(ed->msg, 64, ed->kp.secret_key.data, ed->kp.secret_key.len, &ed->sig), "c-abi ed25519 sign");
    ed25519_verify(ed, 1);
    add_case("ed25519-keygen", 0, "", ed25519_keygen, NULL);
    add_case("ed25519-sign", 64, "", ed25519_sign, ed);
    add_case("ed25519-verify", 64, "", ed25519_verify, ed);

    keys* x = make_keys(cb.x25519_keygen, 0, "c-abi x25519 keygen");
    cb_ok(cb.x25519_keygen(&x->peer), "c-abi x25519 peer keygen");
    CryptoBuffer ab, ba;
    cb_ok(cb.x25519_shared_secret(x->kp.secret_key.data, 32, x->peer.public_key.data, 32, &ab), "c-abi x25519");
    cb_ok(cb.x25519_shared_secret(x->peer.secret_key.data, 32, x->kp.public_key.data, 32, &ba), "c-abi x25519");
    require(ab.len == 32 && ba.len == 32 && memcmp(ab.data, ba.data, 32) == 0, "c-abi x25519 sides agree");
    add_case("x25519", 0, "", x25519, x);

    keys* p = make_keys(cb.p256_keygen, 64, "c-abi p256 keygen");
    cb_ok(cb.p256_sign(p->kp.secret_key.data, 32, p->msg, 64, &p->sig), "c-abi p256 sign");
    p256_verify(p, 1);
    add_case("p256-sign", 64, "", p256_sign, p);
    add_case("p256-verify", 64, "", p256_verify, p);

    keys* k = make_keys(cb.secp256k1_keygen, 32, "c-abi secp256k1 keygen");
    cb_ok(cb.secp256k1_sign(k->msg, k->kp.secret_key.data, 32, &k->sig), "c-abi secp256k1 sign");
    cb_ok(cb.secp256k1_verify(k->msg, k->sig.data, 64, k->kp.public_key.data, k->kp.public_key.len),
          "c-abi secp256k1 verifies");
    add_case("secp256k1-sign", 32, "", secp256k1_sign, k);

    keys* b = make_keys(cb.bls_keygen, 64, "c-abi bls12-381 keygen");
    cb_ok(cb.bls_sign(b->msg, 64, b->kp.secret_key.data, b->kp.secret_key.len, &b->sig), "c-abi bls12-381 sign");
    bls_verify(b, 1);
    add_case("bls12381-sign", 64, "", bls_sign, b);
    add_case("bls12381-verify", 64, "", bls_verify, b);
}
