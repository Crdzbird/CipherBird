#include "jni_support.hpp"

namespace cbjni {
namespace {

constexpr std::size_t kEd25519SeedBytes = 32;

bool valid_level(JNIEnv* env, jint level) {
    if (level >= 0 && level <= 2) return true;
    throw_argument(env, "cipherbird: parameter set level is 0 to 2");
    return false;
}

using SignFn = CryptoStatus (*)(const std::uint8_t*, std::size_t, const std::uint8_t*, std::size_t, CryptoBuffer*);
using VerifyFn = CryptoStatus (*)(const std::uint8_t*, std::size_t, const std::uint8_t*, std::size_t,
                                  const std::uint8_t*, std::size_t);
using KeygenFn = CryptoStatus (*)(CryptoKeyPair*);

jobjectArray keygen_with(JNIEnv* env, KeygenFn fn) {
    CryptoKeyPair kp{};
    const CryptoStatus status = fn(&kp);
    return take_pair(env, status, kp);
}

jbyteArray sign_with(JNIEnv* env, SignFn fn, jbyteArray msg, jbyteArray secret_key) {
    Bytes m(env, msg);
    if (!m.ok()) return nullptr;
    Bytes k(env, secret_key);
    if (!k.ok()) return nullptr;
    CryptoBuffer out{};
    const CryptoStatus status = fn(m.data(), m.size(), k.data(), k.size(), &out);
    return take(env, status, out);
}

jboolean verify_with(JNIEnv* env, VerifyFn fn, jbyteArray msg, jbyteArray sig, jbyteArray public_key) {
    Bytes m(env, msg);
    if (!m.ok()) return JNI_FALSE;
    Bytes s(env, sig);
    if (!s.ok()) return JNI_FALSE;
    Bytes k(env, public_key);
    if (!k.ok()) return JNI_FALSE;
    return holds(env, fn(m.data(), m.size(), s.data(), s.size(), k.data(), k.size()));
}

jobjectArray ed25519_keygen(JNIEnv* env, jobject) {
    return keygen_with(env, cipherbird_ed25519_keygen);
}

jobjectArray ed25519_keygen_from_seed(JNIEnv* env, jobject, jbyteArray seed) {
    Bytes s(env, seed);
    if (!s.ok()) return nullptr;
    if (s.size() != kEd25519SeedBytes) {
        throw_argument(env, "cipherbird: an Ed25519 seed is 32 bytes");
        return nullptr;
    }
    CryptoKeyPair kp{};
    const CryptoStatus status = cipherbird_ed25519_keygen_from_seed(s.data(), s.size(), &kp);
    return take_pair(env, status, kp);
}

jbyteArray ed25519_sign(JNIEnv* env, jobject, jbyteArray msg, jbyteArray secret_key) {
    return sign_with(env, cipherbird_ed25519_sign, msg, secret_key);
}

jboolean ed25519_verify(JNIEnv* env, jobject, jbyteArray msg, jbyteArray sig, jbyteArray public_key) {
    return verify_with(env, cipherbird_ed25519_verify, msg, sig, public_key);
}

jobjectArray hybrid_sig_keygen(JNIEnv* env, jobject) {
    return keygen_with(env, cipherbird_hybrid_sig_keygen);
}

jbyteArray hybrid_sig_sign(JNIEnv* env, jobject, jbyteArray msg, jbyteArray secret_key) {
    return sign_with(env, cipherbird_hybrid_sig_sign, msg, secret_key);
}

jboolean hybrid_sig_verify(JNIEnv* env, jobject, jbyteArray msg, jbyteArray sig, jbyteArray public_key) {
    return verify_with(env, cipherbird_hybrid_sig_verify, msg, sig, public_key);
}

jobjectArray ml_dsa_keygen(JNIEnv* env, jobject, jint level) {
    if (!valid_level(env, level)) return nullptr;
    CryptoKeyPair kp{};
    const CryptoStatus status = cipherbird_ml_dsa_keygen(level, &kp);
    return take_pair(env, status, kp);
}

jbyteArray ml_dsa_sign(JNIEnv* env, jobject, jbyteArray msg, jbyteArray secret_key, jint level) {
    if (!valid_level(env, level)) return nullptr;
    Bytes m(env, msg);
    if (!m.ok()) return nullptr;
    Bytes k(env, secret_key);
    if (!k.ok()) return nullptr;
    CryptoBuffer out{};
    const CryptoStatus status = cipherbird_ml_dsa_sign(m.data(), m.size(), k.data(), k.size(), level, &out);
    return take(env, status, out);
}

jboolean ml_dsa_verify(JNIEnv* env, jobject, jbyteArray msg, jbyteArray sig, jbyteArray public_key, jint level) {
    if (!valid_level(env, level)) return JNI_FALSE;
    Bytes m(env, msg);
    if (!m.ok()) return JNI_FALSE;
    Bytes s(env, sig);
    if (!s.ok()) return JNI_FALSE;
    Bytes k(env, public_key);
    if (!k.ok()) return JNI_FALSE;
    return holds(env, cipherbird_ml_dsa_verify(m.data(), m.size(), s.data(), s.size(), k.data(), k.size(), level));
}

const JNINativeMethod kMethods[] = {
    {"ed25519Keygen", "()[[B", reinterpret_cast<void*>(ed25519_keygen)},
    {"ed25519KeygenFromSeed", "([B)[[B", reinterpret_cast<void*>(ed25519_keygen_from_seed)},
    {"ed25519Sign", "([B[B)[B", reinterpret_cast<void*>(ed25519_sign)},
    {"ed25519Verify", "([B[B[B)Z", reinterpret_cast<void*>(ed25519_verify)},
    {"hybridSigKeygen", "()[[B", reinterpret_cast<void*>(hybrid_sig_keygen)},
    {"hybridSigSign", "([B[B)[B", reinterpret_cast<void*>(hybrid_sig_sign)},
    {"hybridSigVerify", "([B[B[B)Z", reinterpret_cast<void*>(hybrid_sig_verify)},
    {"mlDsaKeygen", "(I)[[B", reinterpret_cast<void*>(ml_dsa_keygen)},
    {"mlDsaSign", "([B[BI)[B", reinterpret_cast<void*>(ml_dsa_sign)},
    {"mlDsaVerify", "([B[B[BI)Z", reinterpret_cast<void*>(ml_dsa_verify)},
};

}

bool register_sign(JNIEnv* env, jclass cls) {
    return register_methods(env, cls, kMethods, static_cast<int>(sizeof(kMethods) / sizeof(kMethods[0])));
}

}
