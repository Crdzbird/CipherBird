/** C ABI cases: ML-KEM-768, ML-DSA-65 and the X25519 + ML-KEM-768 hybrid KEM. */
#include <stdlib.h>
#include <string.h>

#include "cases.h"

/** A key pair with one encapsulation (or one signature) made from it. */
typedef struct {
    CryptoKeyPair kp;
    CryptoKemEncapsResult enc;
    uint8_t* msg;
    CryptoBuffer sig;
} pq_keys;

static void mlkem768_keygen(void* p, uint64_t n) {
    (void)p;
    for (uint64_t i = 0; i < n; ++i) {
        CryptoKeyPair out;
        cb_ok(cb.ml_kem_keygen(CIPHERBIRD_ML_KEM_768, &out), "mlkem768_keygen");
        bench_sink ^= out.public_key.data[0];
        cb.keypair_free(&out);
    }
}

static void mlkem768_encaps(void* p, uint64_t n) {
    pq_keys* k = p;
    for (uint64_t i = 0; i < n; ++i) {
        CryptoKemEncapsResult out;
        cb_ok(cb.ml_kem_encapsulate(k->kp.public_key.data, k->kp.public_key.len, CIPHERBIRD_ML_KEM_768, &out),
              "mlkem768_encaps");
        bench_sink ^= out.shared_secret.data[0];
        cb.kem_encaps_free(&out);
    }
}

static void mlkem768_decaps(void* p, uint64_t n) {
    pq_keys* k = p;
    for (uint64_t i = 0; i < n; ++i) {
        CryptoBuffer out;
        cb_ok(cb.ml_kem_decapsulate(k->enc.ciphertext.data, k->enc.ciphertext.len, k->kp.secret_key.data,
                                    k->kp.secret_key.len, CIPHERBIRD_ML_KEM_768, &out), "mlkem768_decaps");
        take(&out);
    }
}

static void mldsa65_keygen(void* p, uint64_t n) {
    (void)p;
    for (uint64_t i = 0; i < n; ++i) {
        CryptoKeyPair out;
        cb_ok(cb.ml_dsa_keygen(CIPHERBIRD_ML_DSA_65, &out), "mldsa65_keygen");
        bench_sink ^= out.public_key.data[0];
        cb.keypair_free(&out);
    }
}

static void mldsa65_sign(void* p, uint64_t n) {
    pq_keys* k = p;
    for (uint64_t i = 0; i < n; ++i) {
        CryptoBuffer out;
        cb_ok(cb.ml_dsa_sign(k->msg, 64, k->kp.secret_key.data, k->kp.secret_key.len, CIPHERBIRD_ML_DSA_65, &out),
              "mldsa65_sign");
        take(&out);
    }
}

static void mldsa65_verify(void* p, uint64_t n) {
    pq_keys* k = p;
    for (uint64_t i = 0; i < n; ++i)
        cb_ok(cb.ml_dsa_verify(k->msg, 64, k->sig.data, k->sig.len, k->kp.public_key.data, k->kp.public_key.len,
                               CIPHERBIRD_ML_DSA_65), "mldsa65_verify");
}

/** One encapsulation and one decapsulation, the unit of hybrid-kem-x25519-mlkem768. */
static void hybrid_kem(void* p, uint64_t n) {
    pq_keys* k = p;
    for (uint64_t i = 0; i < n; ++i) {
        CryptoKemEncapsResult enc;
        CryptoBuffer ss;
        cb_ok(cb.hybrid_kem_encapsulate(k->kp.public_key.data, k->kp.public_key.len, &enc), "hybrid_kem encapsulate");
        cb_ok(cb.hybrid_kem_decapsulate(enc.ciphertext.data, enc.ciphertext.len, k->kp.secret_key.data,
                                        k->kp.secret_key.len, &ss), "hybrid_kem decapsulate");
        cb.kem_encaps_free(&enc);
        take(&ss);
    }
}

static pq_keys* new_keys(void) {
    pq_keys* k = calloc(1, sizeof *k);
    require(k != NULL, "allocating a case");
    return k;
}

static void require_agreement(const CryptoKemEncapsResult* enc, CryptoBuffer* ss, const char* what) {
    require(ss->len == enc->shared_secret.len && memcmp(ss->data, enc->shared_secret.data, ss->len) == 0, what);
    cb.buffer_free(ss);
}

void add_post_quantum_cases(void) {
    pq_keys* kem = new_keys();
    CryptoBuffer ss;
    cb_ok(cb.ml_kem_keygen(CIPHERBIRD_ML_KEM_768, &kem->kp), "c-abi ml-kem-768 keygen");
    cb_ok(cb.ml_kem_encapsulate(kem->kp.public_key.data, kem->kp.public_key.len, CIPHERBIRD_ML_KEM_768, &kem->enc),
          "c-abi ml-kem-768 encapsulate");
    cb_ok(cb.ml_kem_decapsulate(kem->enc.ciphertext.data, kem->enc.ciphertext.len, kem->kp.secret_key.data,
                                kem->kp.secret_key.len, CIPHERBIRD_ML_KEM_768, &ss), "c-abi ml-kem-768 decapsulate");
    require_agreement(&kem->enc, &ss, "c-abi ml-kem-768 sides agree");
    add_case("mlkem768-keygen", 0, "", mlkem768_keygen, NULL);
    add_case("mlkem768-encaps", 0, "", mlkem768_encaps, kem);
    add_case("mlkem768-decaps", 0, "", mlkem768_decaps, kem);

    pq_keys* dsa = new_keys();
    dsa->msg = random_bytes(64);
    cb_ok(cb.ml_dsa_keygen(CIPHERBIRD_ML_DSA_65, &dsa->kp), "c-abi ml-dsa-65 keygen");
    cb_ok(cb.ml_dsa_sign(dsa->msg, 64, dsa->kp.secret_key.data, dsa->kp.secret_key.len, CIPHERBIRD_ML_DSA_65, &dsa->sig),
          "c-abi ml-dsa-65 sign");
    mldsa65_verify(dsa, 1);
    add_case("mldsa65-keygen", 0, "", mldsa65_keygen, NULL);
    add_case("mldsa65-sign", 64, "", mldsa65_sign, dsa);
    add_case("mldsa65-verify", 64, "", mldsa65_verify, dsa);

    pq_keys* hy = new_keys();
    cb_ok(cb.hybrid_kem_keygen(&hy->kp), "c-abi hybrid kem keygen");
    cb_ok(cb.hybrid_kem_encapsulate(hy->kp.public_key.data, hy->kp.public_key.len, &hy->enc), "c-abi hybrid kem encapsulate");
    cb_ok(cb.hybrid_kem_decapsulate(hy->enc.ciphertext.data, hy->enc.ciphertext.len, hy->kp.secret_key.data,
                                    hy->kp.secret_key.len, &ss), "c-abi hybrid kem decapsulate");
    require_agreement(&hy->enc, &ss, "c-abi hybrid kem sides agree");
    add_case("hybrid-kem-x25519-mlkem768", 0, "X25519 and ML-KEM-768 joined by HKDF-SHA256 (library-native combiner)",
             hybrid_kem, hy);
}
