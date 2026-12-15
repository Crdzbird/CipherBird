/** C ABI cases: hashes, HMAC, the AEADs and Argon2id. */
#include <stdlib.h>
#include <string.h>

#include "cases.h"

#define SHA256_ABC "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
#define BLAKE2B256_ABC "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"
#define BLAKE3_ABC "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
#define HMAC_TC6_MESSAGE "Test Using Larger Than Block-Size Key - Hash Key First"
#define HMAC_TC6_SHA256 "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"

static const char NONCE_NOTE[] = "the engine draws the nonce; nonce||ciphertext||tag comes back in a new CryptoBuffer";

/** A message and a key, made once per case. */
typedef struct {
    const uint8_t* msg;
    size_t len;
    const uint8_t* key;
} input;

static input* make_input(size_t len) {
    input* in = malloc(sizeof *in);
    require(in != NULL, "allocating a case");
    in->msg = random_bytes(len);
    in->len = len;
    in->key = random_bytes(32);
    return in;
}

#define BODY(name, call)                                  \
    static void name(void* p, uint64_t n) {               \
        input* in = p;                                    \
        for (uint64_t i = 0; i < n; ++i) {                \
            CryptoBuffer out;                             \
            cb_ok(call, #name);                           \
            take(&out);                                   \
        }                                                 \
    }

BODY(sha256, cb.sha256(in->msg, in->len, &out))
BODY(sha512, cb.sha512(in->msg, in->len, &out))
BODY(blake2b_256, cb.blake2b_keyed(in->msg, in->len, NULL, 0, 32, &out))
BODY(blake3_256, cb.blake3(in->msg, in->len, 32, &out))
BODY(hmac_sha256, cb.hmac_sha256(in->msg, in->len, in->key, 32, &out))
BODY(xchacha20poly1305, cb.xchacha20_encrypt(in->msg, in->len, in->key, 32, NULL, 0, &out))
BODY(aes256gcm, cb.aes256gcm_encrypt(in->msg, in->len, in->key, 32, NULL, 0, &out))
BODY(aes256gcm_open, cb.aes256gcm_decrypt(in->msg, in->len, in->key, 32, NULL, 0, &out))
BODY(argon2id, cb.argon2id_derive((const char*)in->msg, in->key, 16, 32, 3, 65536u * 1024u, &out))

static void check_digest(CryptoStatus status, CryptoBuffer* out, const char* hex, const char* what) {
    cb_ok(status, what);
    require(equals_hex(out->data, out->len, hex), what);
    cb.buffer_free(out);
}

static void check(void) {
    const uint8_t abc[] = {'a', 'b', 'c'};
    CryptoBuffer out;
    check_digest(cb.sha256(abc, 3, &out), &out, SHA256_ABC, "c-abi sha256(abc)");
    check_digest(cb.blake2b_keyed(abc, 3, NULL, 0, 32, &out), &out, BLAKE2B256_ABC, "c-abi blake2b-256(abc)");
    check_digest(cb.blake3(abc, 3, 32, &out), &out, BLAKE3_ABC, "c-abi blake3(abc)");
    uint8_t key[131];
    memset(key, 0xaa, sizeof key);
    check_digest(cb.hmac_sha256((const uint8_t*)HMAC_TC6_MESSAGE, strlen(HMAC_TC6_MESSAGE), key, sizeof key, &out), &out,
                 HMAC_TC6_SHA256, "c-abi hmac-sha256 RFC 4231 case 6");
    require(cb.aes256gcm_available() != 0, "c-abi aes256gcm is available");
    input* in = make_input(1000);
    CryptoBuffer sealed, back;
    cb_ok(cb.xchacha20_encrypt(in->msg, in->len, in->key, 32, NULL, 0, &sealed), "c-abi xchacha20 encrypt");
    cb_ok(cb.xchacha20_decrypt(sealed.data, sealed.len, in->key, 32, NULL, 0, &back), "c-abi xchacha20 decrypt");
    require(back.len == in->len && memcmp(back.data, in->msg, in->len) == 0, "c-abi xchacha20poly1305 round trip");
    cb.buffer_free(&sealed);
    cb.buffer_free(&back);
    cb_ok(cb.aes256gcm_encrypt(in->msg, in->len, in->key, 32, NULL, 0, &sealed), "c-abi aes256gcm encrypt");
    cb_ok(cb.aes256gcm_decrypt(sealed.data, sealed.len, in->key, 32, NULL, 0, &back), "c-abi aes256gcm decrypt");
    require(back.len == in->len && memcmp(back.data, in->msg, in->len) == 0, "c-abi aes256gcm round trip");
    cb.buffer_free(&sealed);
    cb.buffer_free(&back);
}

/** A 1 MiB AES-GCM box sealed once, to time decryption. */
static input* make_sealed(void) {
    input* plain = make_input(MIB);
    CryptoBuffer sealed;
    cb_ok(cb.aes256gcm_encrypt(plain->msg, plain->len, plain->key, 32, NULL, 0, &sealed), "c-abi aes256gcm encrypt");
    input* in = malloc(sizeof *in);
    require(in != NULL, "allocating a case");
    in->msg = sealed.data;
    in->len = sealed.len;
    in->key = plain->key;
    return in;
}

/** A 32-character password (a C string, as the ABI takes it) with a 16-byte salt in key. */
static input* make_password(void) {
    input* in = make_input(33);
    uint8_t* pw = (uint8_t*)in->msg;
    for (size_t i = 0; i < 32; ++i) pw[i] = (uint8_t)('a' + pw[i] % 26);
    pw[32] = 0;
    return in;
}

void add_symmetric_cases(void) {
    check();
    const size_t three[] = {64, KIB, MIB};
    for (size_t i = 0; i < 3; ++i) add_case("sha256", three[i], "", sha256, make_input(three[i]));
    for (size_t i = 1; i < 3; ++i) add_case("sha512", three[i], "", sha512, make_input(three[i]));
    for (size_t i = 1; i < 3; ++i) add_case("blake2b-256", three[i], "", blake2b_256, make_input(three[i]));
    for (size_t i = 1; i < 3; ++i) add_case("blake3-256", three[i], "", blake3_256, make_input(three[i]));
    add_case("hmac-sha256", KIB, "", hmac_sha256, make_input(KIB));
    for (size_t i = 0; i < 3; ++i) add_case("xchacha20poly1305", three[i], NONCE_NOTE, xchacha20poly1305, make_input(three[i]));
    for (size_t i = 0; i < 3; ++i) add_case("aes256gcm", three[i], NONCE_NOTE, aes256gcm, make_input(three[i]));
    add_case("aes256gcm-open", MIB, "", aes256gcm_open, make_sealed());
    add_case("argon2id", 32, "", argon2id, make_password());
}
