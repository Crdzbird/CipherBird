#include "jni_support.hpp"

namespace cbjni {
namespace {

bool valid_level(JNIEnv* env, jint level) {
    if (level >= 0 && level <= 2) return true;
    throw_argument(env, "cipherbird: parameter set level is 0 to 2");
    return false;
}

jobjectArray x25519_keygen(JNIEnv* env, jobject) {
    CryptoKeyPair kp{};
    const CryptoStatus status = cipherbird_x25519_keygen(&kp);
    return take_pair(env, status, kp);
}

jbyteArray x25519_shared_secret(JNIEnv* env, jobject, jbyteArray our_secret, jbyteArray their_public) {
    Bytes o(env, our_secret);
    if (!o.ok()) return nullptr;
    Bytes t(env, their_public);
    if (!t.ok()) return nullptr;
    CryptoBuffer out{};
    const CryptoStatus status = cipherbird_x25519_shared_secret(o.data(), o.size(), t.data(), t.size(), &out);
    return take(env, status, out);
}

jobjectArray hybrid_kem_keygen(JNIEnv* env, jobject) {
    CryptoKeyPair kp{};
    const CryptoStatus status = cipherbird_hybrid_kem_keygen(&kp);
    return take_pair(env, status, kp);
}

jobjectArray hybrid_kem_encapsulate(JNIEnv* env, jobject, jbyteArray public_key) {
    Bytes k(env, public_key);
    if (!k.ok()) return nullptr;
    CryptoKemEncapsResult r{};
    const CryptoStatus status = cipherbird_hybrid_kem_encapsulate(k.data(), k.size(), &r);
    return take_encaps(env, status, r);
}

jbyteArray hybrid_kem_decapsulate(JNIEnv* env, jobject, jbyteArray ciphertext, jbyteArray secret_key) {
    Bytes c(env, ciphertext);
    if (!c.ok()) return nullptr;
    Bytes k(env, secret_key);
    if (!k.ok()) return nullptr;
    CryptoBuffer out{};
    const CryptoStatus status = cipherbird_hybrid_kem_decapsulate(c.data(), c.size(), k.data(), k.size(), &out);
    return take(env, status, out);
}

jobjectArray ml_kem_keygen(JNIEnv* env, jobject, jint level) {
    if (!valid_level(env, level)) return nullptr;
    CryptoKeyPair kp{};
    const CryptoStatus status = cipherbird_ml_kem_keygen(level, &kp);
    return take_pair(env, status, kp);
}

jobjectArray ml_kem_encapsulate(JNIEnv* env, jobject, jbyteArray public_key, jint level) {
    if (!valid_level(env, level)) return nullptr;
    Bytes k(env, public_key);
    if (!k.ok()) return nullptr;
    CryptoKemEncapsResult r{};
    const CryptoStatus status = cipherbird_ml_kem_encapsulate(k.data(), k.size(), level, &r);
    return take_encaps(env, status, r);
}

jbyteArray ml_kem_decapsulate(JNIEnv* env, jobject, jbyteArray ciphertext, jbyteArray secret_key, jint level) {
    if (!valid_level(env, level)) return nullptr;
    Bytes c(env, ciphertext);
    if (!c.ok()) return nullptr;
    Bytes k(env, secret_key);
    if (!k.ok()) return nullptr;
    CryptoBuffer out{};
    const CryptoStatus status = cipherbird_ml_kem_decapsulate(c.data(), c.size(), k.data(), k.size(), level, &out);
    return take(env, status, out);
}

const JNINativeMethod kMethods[] = {
    {"x25519Keygen", "()[[B", reinterpret_cast<void*>(x25519_keygen)},
    {"x25519SharedSecret", "([B[B)[B", reinterpret_cast<void*>(x25519_shared_secret)},
    {"hybridKemKeygen", "()[[B", reinterpret_cast<void*>(hybrid_kem_keygen)},
    {"hybridKemEncapsulate", "([B)[[B", reinterpret_cast<void*>(hybrid_kem_encapsulate)},
    {"hybridKemDecapsulate", "([B[B)[B", reinterpret_cast<void*>(hybrid_kem_decapsulate)},
    {"mlKemKeygen", "(I)[[B", reinterpret_cast<void*>(ml_kem_keygen)},
    {"mlKemEncapsulate", "([BI)[[B", reinterpret_cast<void*>(ml_kem_encapsulate)},
    {"mlKemDecapsulate", "([B[BI)[B", reinterpret_cast<void*>(ml_kem_decapsulate)},
};

}

bool register_kem(JNIEnv* env, jclass cls) {
    return register_methods(env, cls, kMethods, static_cast<int>(sizeof(kMethods) / sizeof(kMethods[0])));
}

}
