/// A small shared library that tests/test_openssl_threads.cpp loads with
/// dlopen and unloads with dlclose. It holds the same OpensslCall as every
/// libcrypto entry point of the engine, so it creates the thread exit key on
/// Apple platforms, but it has no thread-local variables. dyld never unloads
/// an image that has them, and the full engine does (PASETO's nonce batch,
/// stb_image, liboqs), so only an image like this one shows what happens to
/// the key when its code is unmapped.
#include <cipherbird/detail/openssl_threads.hpp>
#include <openssl/evp.h>

/// 0 when SHA-256 over a fixed message ran through libcrypto under an
/// OpensslCall, 1 otherwise.
extern "C" __attribute__((visibility("default"))) int cipherbird_unload_probe_digest(void) {
    const crypto::detail::OpensslCall call;
    if (!call.ready()) return 1;
    static const unsigned char message[] = {'u', 'n', 'l', 'o', 'a', 'd'};
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int size = 0;
    if (EVP_Digest(message, sizeof message, digest, &size, EVP_sha256(), nullptr) != 1) return 1;
    return size == 32 ? 0 : 1;
}
