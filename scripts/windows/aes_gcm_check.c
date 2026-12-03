/*
 * Cross-checks the two AES-256-GCM implementations the engine can take on
 * this machine, libsodium (AES-NI) and OpenSSL EVP, as built for the Windows
 * dependency set: the same key, nonce, AAD and plaintext must give the same
 * ciphertext and tag, and each must open the other's output, at sizes around
 * the block, the 8-block batch and the buffer boundaries. build_dll.sh runs
 * it in a native build. Exit status 0 means every case held.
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
    if (!crypto_aead_aes256gcm_is_available()) {
        printf("libsodium AES-256-GCM is not available on this CPU; nothing to cross-check\n");
        return 0;
    }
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
            crypto_aead_aes256gcm_encrypt(sod, &sod_len, pt, (unsigned long long)n, aad, (unsigned long long)a,
                                          NULL, iv, key);
            int ssl_ok = evp(1, key, iv, aad, a, pt, n, ssl, tag);
            memcpy(ssl + n, tag, 16);
            int same = ssl_ok && sod_len == (unsigned long long)n + 16 && memcmp(sod, ssl, (size_t)n + 16) == 0;
            int sod_opens_ssl = crypto_aead_aes256gcm_decrypt(back, &back_len, NULL, ssl, (unsigned long long)n + 16,
                                                              aad, (unsigned long long)a, iv, key) == 0
                                && back_len == (unsigned long long)n && memcmp(back, pt, (size_t)n) == 0;
            int ssl_opens_sod = evp(0, key, iv, aad, a, sod, n, back, sod + n) && memcmp(back, pt, (size_t)n) == 0;
            if (!same || !sod_opens_ssl || !ssl_opens_sod) {
                int first = -1;
                for (int i = 0; i < n + 16 && first < 0; i++) if (sod[i] != ssl[i]) first = i;
                printf("MISMATCH n=%d aad=%d: same=%d libsodium-opens-openssl=%d openssl-opens-libsodium=%d "
                       "first differing byte %d\n", n, a, same, sod_opens_ssl, ssl_opens_sod, first);
                failures++;
            }
            free(pt); free(sod); free(ssl); free(back);
        }
    }
    printf("AES-256-GCM cross-check: %d of %d cases differ\n", failures,
           (int)(2 * sizeof sizes / sizeof sizes[0]));
    return failures ? 1 : 0;
}
