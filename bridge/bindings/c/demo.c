/* CipherBird C-ABI reference demo. Exercises hashing, the vault, and the keyring
 * (envelope/key-slots) end to end, and the v4 error model: every fallible call
 * returns a CryptoStatus, and cipherbird_last_error() describes the failure.
 * Built natively, and also run on the iOS simulator and Android emulator to
 * verify the ABI on every native platform.
 *
 * Native build (see Makefile / verify script):
 *   cc bridge/bindings/c/demo.c -Ibridge -Lbuild/release -lcipherbird_c \
 *      -Wl,-rpath,build/release -o build/c_demo && ./build/c_demo
 */
#include "cipherbird_c.h"
#include <stdio.h>
#include <string.h>

/* Report a failed call with its status name and message; returns 1 so a
 * caller can write `if (s != CIPHERBIRD_OK) return fail("what", s);`. */
static int fail(const char* what, CryptoStatus s) {
    printf("FAIL %s: %s: %s\n", what, cipherbird_status_name(s), cipherbird_last_error());
    return 1;
}

static int bufeq(const CryptoBuffer* a, const CryptoBuffer* b) {
    return a->len == b->len && a->data && b->data && memcmp(a->data, b->data, a->len) == 0;
}

int main(void) {
    CryptoStatus s = cipherbird_init();
    if (s != CIPHERBIRD_OK) return fail("init", s);
    printf("version %s\n", cipherbird_version());
    uint32_t abi = cipherbird_abi_version();
    printf("abi major %u\n", (unsigned)(abi >> 16));
    if ((abi >> 16) != 4) { printf("FAIL abi major is not 4\n"); return 1; }

    /* SHA-256("abc") known answer */
    unsigned char abc[3] = { 'a', 'b', 'c' };
    CryptoBuffer h;
    s = cipherbird_sha256(abc, 3, &h);
    if (s != CIPHERBIRD_OK) return fail("sha256", s);
    printf("sha256 ");
    for (size_t i = 0; i < h.len; ++i) printf("%02x", h.data[i]);
    printf("\n");
    cipherbird_buffer_free(&h);

    /* Vault seal -> open */
    CryptoBuffer key;
    s = cipherbird_random_bytes(32, &key);
    if (s != CIPHERBIRD_OK) return fail("random_bytes", s);
    CryptoVaultHandle vault = NULL;
    s = cipherbird_vault_create(key.data, key.len, 0, &vault);
    cipherbird_buffer_free(&key);
    if (s != CIPHERBIRD_OK) return fail("vault_create", s);
    const char* msg = "c abi";
    CryptoPacket pkt;
    s = cipherbird_vault_seal(vault, (const unsigned char*)msg, strlen(msg), "ctx", &pkt);
    if (s != CIPHERBIRD_OK) return fail("vault_seal", s);
    CryptoBuffer opened;
    s = cipherbird_vault_open(vault, &pkt, "ctx", &opened);
    if (s != CIPHERBIRD_OK) return fail("vault_open", s);
    printf("vault roundtrip %.*s\n", (int)opened.len, (char*)opened.data);
    cipherbird_buffer_free(&opened);
    s = cipherbird_vault_open(vault, &pkt, "other ctx", &opened);
    printf("vault wrong-aad rejected: %s (%s)\n", s != CIPHERBIRD_OK ? "yes" : "NO",
           cipherbird_status_name(s));
    if (s == CIPHERBIRD_OK) return 1;
    cipherbird_packet_free(&pkt);
    cipherbird_vault_free(vault);

    /* Keyring: 1 device slot (default) + 1 passphrase slot (cross-device) */
    unsigned char factor[32];
    CryptoBuffer fr;
    s = cipherbird_random_bytes(32, &fr);
    if (s != CIPHERBIRD_OK) return fail("random_bytes", s);
    memcpy(factor, fr.data, 32);
    cipherbird_buffer_free(&fr);

    CryptoKeyringHandle kr = NULL;
    s = cipherbird_keyring_create(&kr);
    if (s != CIPHERBIRD_OK) return fail("keyring create", s);
    s = cipherbird_keyring_add_device_slot(kr, factor, 32);
    if (s != CIPHERBIRD_OK) return fail("add device", s);
    s = cipherbird_keyring_add_passphrase_slot(kr, "correct horse", 0);
    if (s != CIPHERBIRD_OK) return fail("add pass", s);
    printf("keyring slots %zu\n", cipherbird_keyring_slot_count(kr));

    CryptoBuffer blob;
    s = cipherbird_keyring_serialise(kr, &blob);
    if (s != CIPHERBIRD_OK) return fail("serialise", s);

    CryptoKeyringHandle kr2 = NULL;
    s = cipherbird_keyring_deserialise(blob.data, blob.len, &kr2);
    if (s != CIPHERBIRD_OK) return fail("deserialise", s);

    CryptoBuffer md, mp;
    s = cipherbird_keyring_unlock_with_device(kr2, factor, 32, &md);
    if (s != CIPHERBIRD_OK) return fail("keyring unlock device", s);
    s = cipherbird_keyring_unlock_with_passphrase(kr2, "correct horse", &mp);
    if (s != CIPHERBIRD_OK) return fail("keyring unlock passphrase", s);
    printf("keyring device==passphrase master: %s\n", bufeq(&md, &mp) ? "yes" : "NO");

    /* Wrong factor must fail, with a status and a message */
    unsigned char wrong[32] = {0};
    CryptoBuffer bad;
    s = cipherbird_keyring_unlock_with_device(kr2, wrong, 32, &bad);
    printf("keyring wrong-factor rejected: %s (%s: %s)\n", s != CIPHERBIRD_OK ? "yes" : "NO",
           cipherbird_status_name(s), cipherbird_last_error());
    if (s == CIPHERBIRD_OK) return 1;

    cipherbird_buffer_free(&md);
    cipherbird_buffer_free(&mp);
    cipherbird_buffer_free(&blob);
    cipherbird_keyring_free(kr);
    cipherbird_keyring_free(kr2);

    printf("C demo OK\n");
    return 0;
}
