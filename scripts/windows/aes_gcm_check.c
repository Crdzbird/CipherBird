/*
 * Checks AES-256-GCM as built for the Windows dependency set, at sizes around
 * the block, the 8-block batch and the buffer boundaries, with and without
 * AAD: OpenSSL EVP must open its own output, and where libsodium's AES-NI
 * path is available the two must give the same ciphertext and tag and open
 * each other's. It prints a digest of every OpenSSL ciphertext, so runs under
 * different OPENSSL_ia32cap masks (which select OpenSSL's AES-NI, AVX-512 or
 * table code) can be compared: the output must not depend on the path.
 * Exit status 0 means every case held.
 */
#include <openssl/evp.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int evp(int enc, const unsigned char *key, const unsigned char *iv, const unsigned char *aad,
               int aad_len, const unsigned char *in, int in_len, unsigned char *out, unsigned char *tag) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len = 0, ok = ctx != NULL;
    ok = ok && EVP_CipherInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL, enc) == 1;
    ok = ok && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1;
    ok = ok && EVP_CipherInit_ex(ctx, NULL, NULL, key, iv, enc) == 1;
    if (ok && aad_len > 0) ok = EVP_CipherUpdate(ctx, NULL, &len, aad, aad_len) == 1;
    if (ok && in_len > 0) ok = EVP_CipherUpdate(ctx, out, &len, in, in_len) == 1;
    if (ok && !enc) ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag) == 1;
    if (ok) ok = EVP_CipherFinal_ex(ctx, out + in_len, &len) == 1;
    if (ok && enc) ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1;
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

int main(void) {
    static const int sizes[] = {0, 1, 15, 16, 17, 31, 32, 63, 64, 65, 127, 128, 129,
                                255, 256, 257, 1000, 1024, 4096, 65537};
    unsigned char key[32], iv[12], aad[40];
    int failures = 0;
    if (sodium_init() < 0) return 2;
    const int sodium = crypto_aead_aes256gcm_is_available();
    crypto_generichash_state digest;
    unsigned char sum[16];
    crypto_generichash_init(&digest, NULL, 0, sizeof sum);
    printf("libsodium AES-256-GCM %s\n", sodium ? "available" : "not available on this CPU");
    for (int i = 0; i < 32; i++) key[i] = (unsigned char)(i * 7);
    for (int i = 0; i < 12; i++) iv[i] = (unsigned char)(200 - i);
    for (int i = 0; i < 40; i++) aad[i] = (unsigned char)(255 - i);
    for (size_t s = 0; s < sizeof sizes / sizeof sizes[0]; s++) {
        for (int a = 0; a <= 40; a += 40) {
            int n = sizes[s];
            unsigned char *pt = malloc((size_t)n + 1), *sod = malloc((size_t)n + 16),
                          *ssl = malloc((size_t)n + 16), *back = malloc((size_t)n + 1);
            unsigned char tag[16];
            unsigned long long sod_len = 0, back_len = 0;
            for (int i = 0; i < n; i++) pt[i] = (unsigned char)(i * 31);
            int ssl_ok = evp(1, key, iv, aad, a, pt, n, ssl, tag);
            memcpy(ssl + n, tag, 16);
            crypto_generichash_update(&digest, ssl, (unsigned long long)n + 16);
            int ssl_opens_ssl = ssl_ok && evp(0, key, iv, aad, a, ssl, n, back, ssl + n)
                                && memcmp(back, pt, (size_t)n) == 0;
            int same = 1, sod_opens_ssl = 1, ssl_opens_sod = 1, first = -1;
            if (sodium) {
                crypto_aead_aes256gcm_encrypt(sod, &sod_len, pt, (unsigned long long)n, aad,
                                              (unsigned long long)a, NULL, iv, key);
                same = sod_len == (unsigned long long)n + 16 && memcmp(sod, ssl, (size_t)n + 16) == 0;
                sod_opens_ssl = crypto_aead_aes256gcm_decrypt(back, &back_len, NULL, ssl, (unsigned long long)n + 16,
                                                              aad, (unsigned long long)a, iv, key) == 0
                                && back_len == (unsigned long long)n && memcmp(back, pt, (size_t)n) == 0;
                ssl_opens_sod = evp(0, key, iv, aad, a, sod, n, back, sod + n) && memcmp(back, pt, (size_t)n) == 0;
                for (int i = 0; i < n + 16 && first < 0; i++) if (sod[i] != ssl[i]) first = i;
            }
            if (!ssl_opens_ssl || !same || !sod_opens_ssl || !ssl_opens_sod) {
                printf("MISMATCH n=%d aad=%d: openssl-round-trip=%d same-as-libsodium=%d "
                       "libsodium-opens-openssl=%d openssl-opens-libsodium=%d first differing byte %d\n",
                       n, a, ssl_opens_ssl, same, sod_opens_ssl, ssl_opens_sod, first);
                failures++;
            }
            free(pt); free(sod); free(ssl); free(back);
        }
    }
    crypto_generichash_final(&digest, sum, sizeof sum);
    printf("OpenSSL ciphertext digest ");
    for (size_t i = 0; i < sizeof sum; i++) printf("%02x", sum[i]);
    printf("\nAES-256-GCM check: %d of %d cases failed\n", failures,
           (int)(2 * sizeof sizes / sizeof sizes[0]));
    return failures ? 1 : 0;
}
