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
    if (cipherbird_init() != 0) return fail("cipherbird_init");

    CryptoBufferResult h = cipherbird_sha256((const uint8_t *)"abc", 3);
    if (h.error || h.buf.len != 32 || memcmp(h.buf.data, abc_sha256, 32) != 0) return fail("SHA-256 of abc");
    cipherbird_buffer_free(&h.buf);

    for (int i = 0; i < 32; i++) key[i] = (unsigned char)(i * 7);
    for (int i = 0; i < 300; i++) msg[i] = (unsigned char)(i * 31);
    CryptoBufferResult box = cipherbird_aes256gcm_encrypt(msg, sizeof msg, key, sizeof key, key, 8);
    if (box.error) return fail("AES-256-GCM encrypt");
    CryptoBufferResult back = cipherbird_aes256gcm_decrypt(box.buf.data, box.buf.len, key, sizeof key, key, 8);
    if (back.error || back.buf.len != sizeof msg || memcmp(back.buf.data, msg, sizeof msg) != 0)
        return fail("AES-256-GCM round trip");
    cipherbird_buffer_free(&box.buf);
    cipherbird_buffer_free(&back.buf);

    char *err = NULL;
    CryptoKeyPair kp = cipherbird_ml_kem_keygen(1);
    CryptoKemEncapsResult enc = cipherbird_ml_kem_encapsulate(kp.public_key.data, kp.public_key.len, 1, &err);
    if (err) return fail("ML-KEM-768 encapsulate");
    CryptoBufferResult ss = cipherbird_ml_kem_decapsulate(enc.ciphertext.data, enc.ciphertext.len,
                                                          kp.secret_key.data, kp.secret_key.len, 1);
    if (ss.error || ss.buf.len != enc.shared_secret.len
        || memcmp(ss.buf.data, enc.shared_secret.data, ss.buf.len) != 0)
        return fail("ML-KEM-768 round trip");
    cipherbird_buffer_free(&ss.buf);
    cipherbird_buffer_free(&enc.ciphertext);
    cipherbird_buffer_free(&enc.shared_secret);
    cipherbird_keypair_free(&kp);

    printf("static archive check: CipherBird %s, SHA-256, AES-256-GCM and ML-KEM-768 hold\n",
           cipherbird_version());
    return 0;
}
