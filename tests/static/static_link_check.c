/*
 * Links the static engine archive (libcipherbird_c.a) into a program and runs
 * known answers through it: SHA-256 of "abc" (FIPS 180-4), an AES-256-GCM
 * round trip, an ML-KEM-768 round trip, and the version string. The build
 * scripts compile and run it after merging the archive; exit status 0 means
 * the archive links on its own (plus the C++ runtime and system libraries)
 * and works.
 */
#include <stdio.h>
#include <string.h>

#include "cipherbird_c.h"

static int fail(const char *what) {
    printf("static archive check FAILED: %s\n", what);
    return 1;
}

int main(void) {
    static const unsigned char abc_sha256[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};
    unsigned char key[32], msg[300];
    if (cipherbird_init() != CIPHERBIRD_OK) return fail("cipherbird_init");

    CryptoBuffer h = {NULL, 0};
    if (cipherbird_sha256((const uint8_t *)"abc", 3, &h) != CIPHERBIRD_OK || h.len != 32
        || memcmp(h.data, abc_sha256, 32) != 0)
        return fail("SHA-256 of abc");
    cipherbird_buffer_free(&h);

    for (int i = 0; i < 32; i++) key[i] = (unsigned char)(i * 7);
    for (int i = 0; i < 300; i++) msg[i] = (unsigned char)(i * 31);
    CryptoBuffer box = {NULL, 0};
    if (cipherbird_aes256gcm_encrypt(msg, sizeof msg, key, sizeof key, key, 8, &box) != CIPHERBIRD_OK)
        return fail("AES-256-GCM encrypt");
    CryptoBuffer back = {NULL, 0};
    if (cipherbird_aes256gcm_decrypt(box.data, box.len, key, sizeof key, key, 8, &back) != CIPHERBIRD_OK
        || back.len != sizeof msg || memcmp(back.data, msg, sizeof msg) != 0)
        return fail("AES-256-GCM round trip");
    cipherbird_buffer_free(&box);
    cipherbird_buffer_free(&back);

    CryptoKeyPair kp;
    if (cipherbird_ml_kem_keygen(CIPHERBIRD_ML_KEM_768, &kp) != CIPHERBIRD_OK) return fail("ML-KEM-768 keygen");
    CryptoKemEncapsResult enc;
    if (cipherbird_ml_kem_encapsulate(kp.public_key.data, kp.public_key.len, CIPHERBIRD_ML_KEM_768, &enc)
        != CIPHERBIRD_OK)
        return fail("ML-KEM-768 encapsulate");
    CryptoBuffer ss = {NULL, 0};
    if (cipherbird_ml_kem_decapsulate(enc.ciphertext.data, enc.ciphertext.len, kp.secret_key.data,
                                      kp.secret_key.len, CIPHERBIRD_ML_KEM_768, &ss) != CIPHERBIRD_OK
        || ss.len != enc.shared_secret.len || memcmp(ss.data, enc.shared_secret.data, ss.len) != 0)
        return fail("ML-KEM-768 round trip");
    cipherbird_buffer_free(&ss);
    cipherbird_kem_encaps_free(&enc);
    cipherbird_keypair_free(&kp);

    printf("static archive check: CipherBird %s, SHA-256, AES-256-GCM and ML-KEM-768 hold\n",
           cipherbird_version());
    return 0;
}
