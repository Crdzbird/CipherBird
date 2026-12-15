/** The flow-* workflows of bench/README.md through the C ABI; bench/core/src/flows.hpp is the reference. */
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#include "cases.h"

#define THREADS 8
#define LEAVES 1024
#define LEAF 64
#define CHUNK (64 * KIB)
#define CHUNKS 256
#define ZERO_ROOT "6cf04127db05441cd833107a52be852868890e4317e6a02ab47683aa75964220"

/** The keys and inputs every flow reads. */
typedef struct {
    CryptoKeyPair ed, kem, p256;
    uint8_t *key, *msg, *salt, *file, *data, *leaves, *token;
    char password[33];
    CryptoBuffer request;
} flow_input;

static CryptoBuffer seal(const uint8_t* key, const uint8_t* msg, size_t len) {
    CryptoBuffer out;
    cb_ok(cb.aes256gcm_encrypt(msg, len, key, 32, NULL, 0, &out), "flow seal");
    return out;
}

static CryptoBuffer open_sealed(const uint8_t* key, const uint8_t* ct, size_t len) {
    CryptoBuffer out;
    cb_ok(cb.aes256gcm_decrypt(ct, len, key, 32, NULL, 0, &out), "flow open");
    return out;
}

static CryptoBuffer digest(const uint8_t* msg, size_t len) {
    CryptoBuffer out;
    cb_ok(cb.sha256(msg, len, &out), "flow sha256");
    return out;
}

static CryptoBuffer sign(const flow_input* in, const CryptoBuffer* msg) {
    CryptoBuffer out;
    cb_ok(cb.ed25519_sign(msg->data, msg->len, in->ed.secret_key.data, in->ed.secret_key.len, &out), "flow sign");
    return out;
}

static void verify(const flow_input* in, const CryptoBuffer* msg, const CryptoBuffer* sig) {
    cb_ok(cb.ed25519_verify(msg->data, msg->len, sig->data, sig->len, in->ed.public_key.data, in->ed.public_key.len),
          "flow verify");
}

static CryptoBuffer derive(const flow_input* in) {
    CryptoBuffer out;
    cb_ok(cb.argon2id_derive(in->password, in->salt, 16, 32, 3, 65536u * 1024u, &out), "flow derive");
    return out;
}

static void password_file(void* p, uint64_t n) {
    flow_input* in = p;
    for (uint64_t i = 0; i < n; ++i) {
        CryptoBuffer key = derive(in);
        CryptoBuffer sealed = seal(key.data, in->file, MIB);
        cb.buffer_free(&key);
        key = derive(in);
        CryptoBuffer back = open_sealed(key.data, sealed.data, sealed.len);
        require(back.len == MIB, "flow-password-file");
        cb.buffer_free(&key);
        cb.buffer_free(&sealed);
        take(&back);
    }
}

static void signed_message(void* p, uint64_t n) {
    flow_input* in = p;
    for (uint64_t i = 0; i < n; ++i) {
        CryptoBuffer sealed = seal(in->key, in->msg, KIB);
        CryptoBuffer sig = sign(in, &sealed);
        verify(in, &sealed, &sig);
        CryptoBuffer back = open_sealed(in->key, sealed.data, sealed.len);
        cb.buffer_free(&sealed);
        cb.buffer_free(&sig);
        take(&back);
    }
}

static void pq_message(void* p, uint64_t n) {
    flow_input* in = p;
    for (uint64_t i = 0; i < n; ++i) {
        CryptoKemEncapsResult enc;
        CryptoBuffer key;
        cb_ok(cb.hybrid_kem_encapsulate(in->kem.public_key.data, in->kem.public_key.len, &enc), "flow encaps");
        CryptoBuffer sealed = seal(enc.shared_secret.data, in->msg, KIB);
        CryptoBuffer sig = sign(in, &sealed);
        verify(in, &sealed, &sig);
        cb_ok(cb.hybrid_kem_decapsulate(enc.ciphertext.data, enc.ciphertext.len, in->kem.secret_key.data,
                                        in->kem.secret_key.len, &key), "flow decaps");
        CryptoBuffer back = open_sealed(key.data, sealed.data, sealed.len);
        cb.kem_encaps_free(&enc);
        cb.buffer_free(&key);
        cb.buffer_free(&sealed);
        cb.buffer_free(&sig);
        take(&back);
    }
}

static void encrypted_backup(void* p, uint64_t n) {
    flow_input* in = p;
    const size_t total = (size_t)CHUNK * CHUNKS;
    for (uint64_t i = 0; i < n; ++i) {
        uint8_t* archive = malloc(total + CHUNKS * 64);
        uint8_t* restored = malloc(total);
        require(archive && restored, "flow-encrypted-backup buffers");
        size_t used = 0, done = 0;
        for (size_t c = 0; c < CHUNKS; ++c) {
            CryptoBuffer part = seal(in->key, in->data + c * CHUNK, CHUNK);
            memcpy(archive + used, part.data, part.len);
            used += part.len;
            cb.buffer_free(&part);
        }
        CryptoBuffer hash = digest(archive, used);
        CryptoBuffer sig = sign(in, &hash);
        cb.buffer_free(&hash);
        hash = digest(archive, used);
        verify(in, &hash, &sig);
        const size_t step = used / CHUNKS;
        for (size_t c = 0; c < CHUNKS; ++c) {
            CryptoBuffer part = open_sealed(in->key, archive + c * step, step);
            memcpy(restored + done, part.data, part.len);
            done += part.len;
            cb.buffer_free(&part);
        }
        require(done == total, "flow-encrypted-backup restores");
        bench_sink ^= restored[0];
        cb.buffer_free(&hash);
        cb.buffer_free(&sig);
        free(archive);
        free(restored);
    }
}

static void merkle_root(const uint8_t* leaves, uint8_t root[32]) {
    uint8_t* level = malloc(LEAVES * 32);
    require(level != NULL, "flow-merkle-tree buffer");
    for (size_t i = 0; i < LEAVES; ++i) {
        CryptoBuffer d = digest(leaves + i * LEAF, LEAF);
        memcpy(level + i * 32, d.data, 32);
        cb.buffer_free(&d);
    }
    for (size_t count = LEAVES; count > 1; count /= 2) {
        for (size_t i = 0; i < count / 2; ++i) {
            CryptoBuffer d = digest(level + i * 64, 64);
            memcpy(level + i * 32, d.data, 32);
            cb.buffer_free(&d);
        }
    }
    memcpy(root, level, 32);
    free(level);
}

static void merkle_tree(void* p, uint64_t n) {
    flow_input* in = p;
    uint8_t root[32];
    for (uint64_t i = 0; i < n; ++i) {
        merkle_root(in->leaves, root);
        bench_sink ^= root[0];
    }
}

static void token_es256(void* p, uint64_t n) {
    flow_input* in = p;
    for (uint64_t i = 0; i < n; ++i) {
        CryptoBuffer sig;
        cb_ok(cb.p256_sign(in->p256.secret_key.data, 32, in->token, 256, &sig), "flow token sign");
        cb_ok(cb.p256_verify(in->p256.public_key.data, in->p256.public_key.len, in->token, 256, sig.data, sig.len),
              "flow token verify");
        take(&sig);
    }
}

/** One thread's share of the requests. */
typedef struct {
    const flow_input* in;
    uint64_t n;
    uint8_t sink;
} share;

static void* serve(void* p) {
    share* s = p;
    const flow_input* in = s->in;
    for (uint64_t i = 0; i < s->n; ++i) {
        CryptoBuffer body = open_sealed(in->key, in->request.data, in->request.len);
        CryptoBuffer hash = digest(body.data, body.len);
        CryptoBuffer answer = seal(in->key, body.data, body.len);
        CryptoBuffer sig = sign(in, &answer);
        s->sink ^= (uint8_t)(hash.data[0] ^ sig.data[0]);
        cb.buffer_free(&body);
        cb.buffer_free(&hash);
        cb.buffer_free(&answer);
        cb.buffer_free(&sig);
    }
    return NULL;
}

static void parallel_api(void* p, uint64_t n) {
    pthread_t threads[THREADS];
    share shares[THREADS];
    for (size_t t = 0; t < THREADS; ++t) {
        share s = {p, n / THREADS + (t < n % THREADS ? 1 : 0), 0};
        shares[t] = s;
        require(pthread_create(&threads[t], NULL, serve, &shares[t]) == 0, "flow-parallel-api thread");
    }
    for (size_t t = 0; t < THREADS; ++t) {
        pthread_join(threads[t], NULL);
        bench_sink ^= shares[t].sink;
    }
}

void add_flow_cases(void) {
    flow_input* in = calloc(1, sizeof *in);
    require(in != NULL, "allocating the flows");
    cb_ok(cb.ed25519_keygen(&in->ed), "flow ed25519 keygen");
    cb_ok(cb.hybrid_kem_keygen(&in->kem), "flow hybrid keygen");
    cb_ok(cb.p256_keygen(&in->p256), "flow p256 keygen");
    in->key = random_bytes(32);
    in->msg = random_bytes(KIB);
    in->salt = random_bytes(16);
    in->file = random_bytes(MIB);
    in->data = random_bytes((size_t)CHUNK * CHUNKS);
    in->leaves = random_bytes(LEAVES * LEAF);
    in->token = random_bytes(256);
    uint8_t* raw = random_bytes(32);
    for (size_t i = 0; i < 32; ++i) in->password[i] = (char)('a' + raw[i] % 26);
    free(raw);
    in->request = seal(in->key, in->msg, KIB);
    CryptoBuffer back = open_sealed(in->key, in->request.data, in->request.len);
    require(back.len == KIB && memcmp(back.data, in->msg, KIB) == 0, "c-abi flow round trip");
    cb.buffer_free(&back);
    uint8_t* zeros = calloc(LEAVES, LEAF);
    uint8_t root[32];
    require(zeros != NULL, "allocating the zero leaves");
    merkle_root(zeros, root);
    require(equals_hex(root, 32, ZERO_ROOT), "c-abi flow merkle root");
    free(zeros);
    const char* note = "every result is a new CryptoBuffer, freed after use";
    add_case("flow-signed-message", KIB, note, signed_message, in);
    add_case("flow-pq-message", KIB, note, pq_message, in);
    add_case("flow-token-es256", 256, note, token_es256, in);
    add_case("flow-password-file", MIB, note, password_file, in);
    add_case("flow-encrypted-backup", (size_t)CHUNK * CHUNKS, note, encrypted_backup, in);
    add_case("flow-merkle-tree", LEAVES * LEAF, note, merkle_tree, in);
    add_case("flow-parallel-api", KIB, note, parallel_api, in);
}
