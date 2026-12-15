#include "jni_support.hpp"

namespace cbjni {
namespace {

constexpr std::size_t kBlake3KeyBytes = 32;

template <typename Handle>
Handle handle_of(jlong h) { return reinterpret_cast<Handle>(static_cast<std::intptr_t>(h)); }

jlong to_handle(void* p) { return static_cast<jlong>(reinterpret_cast<std::intptr_t>(p)); }

bool positive_length(JNIEnv* env, jint n, const char* what) {
    if (n > 0) return true;
    throw_argument(env, what);
    return false;
}

jint init(JNIEnv* env, jobject) {
    const CryptoStatus status = cipherbird_init();
    check(env, status);
    return status;
}

jstring version(JNIEnv* env, jobject) { return env->NewStringUTF(cipherbird_version()); }

jbyteArray random_bytes(JNIEnv* env, jobject, jint n) {
    if (n < 0) {
        throw_argument(env, "cipherbird: random length is negative");
        return nullptr;
    }
    CryptoBuffer out{};
    const CryptoStatus status = cipherbird_random_bytes(static_cast<std::size_t>(n), &out);
    return take(env, status, out);
}

jboolean secure_equal(JNIEnv* env, jobject, jbyteArray a, jbyteArray b) {
    Bytes x(env, a);
    if (!x.ok()) return JNI_FALSE;
    Bytes y(env, b);
    if (!y.ok()) return JNI_FALSE;
    return holds(env, cipherbird_secure_equal(x.data(), x.size(), y.data(), y.size()));
}

jbyteArray sha256(JNIEnv* env, jobject, jbyteArray msg) {
    Bytes m(env, msg);
    if (!m.ok()) return nullptr;
    CryptoBuffer out{};
    const CryptoStatus status = cipherbird_sha256(m.data(), m.size(), &out);
    return take(env, status, out);
}

jbyteArray hmac_sha256(JNIEnv* env, jobject, jbyteArray msg, jbyteArray key) {
    Bytes m(env, msg);
    if (!m.ok()) return nullptr;
    Bytes k(env, key);
    if (!k.ok()) return nullptr;
    CryptoBuffer out{};
    const CryptoStatus status = cipherbird_hmac_sha256(m.data(), m.size(), k.data(), k.size(), &out);
    return take(env, status, out);
}

jboolean hmac_sha256_verify(JNIEnv* env, jobject, jbyteArray msg, jbyteArray mac, jbyteArray key) {
    Bytes m(env, msg);
    if (!m.ok()) return JNI_FALSE;
    Bytes t(env, mac);
    if (!t.ok()) return JNI_FALSE;
    Bytes k(env, key);
    if (!k.ok()) return JNI_FALSE;
    return holds(env, cipherbird_hmac_sha256_verify(m.data(), m.size(), t.data(), t.size(), k.data(), k.size()));
}

jbyteArray sha512(JNIEnv* env, jobject, jbyteArray msg) {
    Bytes m(env, msg);
    if (!m.ok()) return nullptr;
    CryptoBuffer out{};
    const CryptoStatus status = cipherbird_sha512(m.data(), m.size(), &out);
    return take(env, status, out);
}

jbyteArray hmac_sha512(JNIEnv* env, jobject, jbyteArray msg, jbyteArray key) {
    Bytes m(env, msg);
    if (!m.ok()) return nullptr;
    Bytes k(env, key);
    if (!k.ok()) return nullptr;
    CryptoBuffer out{};
    const CryptoStatus status = cipherbird_hmac_sha512(m.data(), m.size(), k.data(), k.size(), &out);
    return take(env, status, out);
}

jboolean hmac_sha512_verify(JNIEnv* env, jobject, jbyteArray msg, jbyteArray mac, jbyteArray key) {
    Bytes m(env, msg);
    if (!m.ok()) return JNI_FALSE;
    Bytes t(env, mac);
    if (!t.ok()) return JNI_FALSE;
    Bytes k(env, key);
    if (!k.ok()) return JNI_FALSE;
    return holds(env, cipherbird_hmac_sha512_verify(m.data(), m.size(), t.data(), t.size(), k.data(), k.size()));
}

jbyteArray hkdf_derive(JNIEnv* env, jobject, jbyteArray ikm, jbyteArray salt, jbyteArray info, jint out_len) {
    if (!positive_length(env, out_len, "cipherbird: HKDF output length must be positive")) return nullptr;
    Bytes i(env, ikm);
    if (!i.ok()) return nullptr;
    Bytes s(env, salt);
    if (!s.ok()) return nullptr;
    Bytes n(env, info);
    if (!n.ok()) return nullptr;
    CryptoBuffer out{};
    const CryptoStatus status = cipherbird_hkdf_derive(i.data(), i.size(), s.data(), s.size(), n.data(), n.size(),
                                                       static_cast<std::size_t>(out_len), &out);
    return take(env, status, out);
}

jbyteArray blake3(JNIEnv* env, jobject, jbyteArray msg, jint out_len) {
    if (!positive_length(env, out_len, "cipherbird: BLAKE3 output length must be positive")) return nullptr;
    Bytes m(env, msg);
    if (!m.ok()) return nullptr;
    CryptoBuffer out{};
    const CryptoStatus status = cipherbird_blake3(m.data(), m.size(), static_cast<std::size_t>(out_len), &out);
    return take(env, status, out);
}

jbyteArray blake3_keyed(JNIEnv* env, jobject, jbyteArray msg, jbyteArray key, jint out_len) {
    if (!positive_length(env, out_len, "cipherbird: BLAKE3 output length must be positive")) return nullptr;
    Bytes m(env, msg);
    if (!m.ok()) return nullptr;
    Bytes k(env, key);
    if (!k.ok()) return nullptr;
    CryptoBuffer out{};
    const CryptoStatus status =
        cipherbird_blake3_keyed(m.data(), m.size(), k.data(), k.size(), static_cast<std::size_t>(out_len), &out);
    return take(env, status, out);
}

jbyteArray blake3_derive_key(JNIEnv* env, jobject, jbyteArray context, jbyteArray ikm, jint out_len) {
    if (!positive_length(env, out_len, "cipherbird: BLAKE3 output length must be positive")) return nullptr;
    Bytes c(env, context, true);
    if (!c.ok()) return nullptr;
    Bytes m(env, ikm);
    if (!m.ok()) return nullptr;
    CryptoBuffer out{};
    const CryptoStatus status =
        cipherbird_blake3_derive_key(c.c_str(), m.data(), m.size(), static_cast<std::size_t>(out_len), &out);
    return take(env, status, out);
}

jlong blake3_hasher_create(JNIEnv* env, jobject, jbyteArray key) {
    CryptoBlake3Handle h = nullptr;
    if (key == nullptr) {
        if (!check(env, cipherbird_blake3_hasher_create(nullptr, 0, &h))) return 0;
        return to_handle(h);
    }
    Bytes k(env, key);
    if (!k.ok()) return 0;
    if (k.size() != kBlake3KeyBytes) {
        throw_argument(env, "cipherbird: a BLAKE3 key is 32 bytes");
        return 0;
    }
    if (!check(env, cipherbird_blake3_hasher_create(k.data(), k.size(), &h))) return 0;
    return to_handle(h);
}

jboolean blake3_hasher_update(JNIEnv* env, jobject, jlong h, jbyteArray data) {
    if (h == 0) {
        throw_state(env, "cipherbird: BLAKE3 hasher is closed");
        return JNI_FALSE;
    }
    Bytes d(env, data);
    if (!d.ok()) return JNI_FALSE;
    return check(env, cipherbird_blake3_hasher_update(handle_of<CryptoBlake3Handle>(h), d.data(), d.size()))
               ? JNI_TRUE
               : JNI_FALSE;
}

jbyteArray blake3_hasher_finalize(JNIEnv* env, jobject, jlong h, jint out_len) {
    if (h == 0) {
        throw_state(env, "cipherbird: BLAKE3 hasher is closed");
        return nullptr;
    }
    if (!positive_length(env, out_len, "cipherbird: BLAKE3 output length must be positive")) return nullptr;
    CryptoBuffer out{};
    const CryptoStatus status =
        cipherbird_blake3_hasher_finalize(handle_of<CryptoBlake3Handle>(h), static_cast<std::size_t>(out_len), &out);
    return take(env, status, out);
}

void blake3_hasher_free(JNIEnv*, jobject, jlong h) { cipherbird_blake3_hasher_free(handle_of<CryptoBlake3Handle>(h)); }

jbyteArray argon2id_hash_str(JNIEnv* env, jobject, jbyteArray password, jlong ops, jlong mem) {
    if (!valid_costs(env, ops, mem)) return nullptr;
    Bytes p(env, password, true);
    if (!p.ok()) return nullptr;
    CryptoBuffer out{};
    const CryptoStatus status =
        cipherbird_argon2id_hash_str(p.c_str(), static_cast<std::uint64_t>(ops), static_cast<std::size_t>(mem), &out);
    return take(env, status, out);
}

jboolean argon2id_verify_str(JNIEnv* env, jobject, jbyteArray password, jbyteArray phc) {
    Bytes p(env, password, true);
    if (!p.ok()) return JNI_FALSE;
    Bytes s(env, phc, true);
    if (!s.ok()) return JNI_FALSE;
    return holds(env, cipherbird_argon2id_verify_str(p.c_str(), s.c_str()));
}

jbyteArray argon2id_derive(JNIEnv* env, jobject, jbyteArray password, jbyteArray salt, jint key_len,
                           jlong ops, jlong mem) {
    if (!positive_length(env, key_len, "cipherbird: Argon2id key length must be positive")) return nullptr;
    if (!valid_costs(env, ops, mem)) return nullptr;
    Bytes p(env, password, true);
    if (!p.ok()) return nullptr;
    Bytes s(env, salt);
    if (!s.ok()) return nullptr;
    CryptoBuffer out{};
    const CryptoStatus status =
        cipherbird_argon2id_derive(p.c_str(), s.data(), s.size(), static_cast<std::size_t>(key_len),
                                   static_cast<std::uint64_t>(ops), static_cast<std::size_t>(mem), &out);
    return take(env, status, out);
}

const JNINativeMethod kMethods[] = {
    {"init", "()I", reinterpret_cast<void*>(init)},
    {"version", "()Ljava/lang/String;", reinterpret_cast<void*>(version)},
    {"randomBytes", "(I)[B", reinterpret_cast<void*>(random_bytes)},
    {"secureEqual", "([B[B)Z", reinterpret_cast<void*>(secure_equal)},
    {"sha256", "([B)[B", reinterpret_cast<void*>(sha256)},
    {"hmacSha256", "([B[B)[B", reinterpret_cast<void*>(hmac_sha256)},
    {"hmacSha256Verify", "([B[B[B)Z", reinterpret_cast<void*>(hmac_sha256_verify)},
    {"sha512", "([B)[B", reinterpret_cast<void*>(sha512)},
    {"hmacSha512", "([B[B)[B", reinterpret_cast<void*>(hmac_sha512)},
    {"hmacSha512Verify", "([B[B[B)Z", reinterpret_cast<void*>(hmac_sha512_verify)},
    {"hkdfDerive", "([B[B[BI)[B", reinterpret_cast<void*>(hkdf_derive)},
    {"blake3", "([BI)[B", reinterpret_cast<void*>(blake3)},
    {"blake3Keyed", "([B[BI)[B", reinterpret_cast<void*>(blake3_keyed)},
    {"blake3DeriveKey", "([B[BI)[B", reinterpret_cast<void*>(blake3_derive_key)},
    {"blake3HasherCreate", "([B)J", reinterpret_cast<void*>(blake3_hasher_create)},
    {"blake3HasherUpdate", "(J[B)Z", reinterpret_cast<void*>(blake3_hasher_update)},
    {"blake3HasherFinalize", "(JI)[B", reinterpret_cast<void*>(blake3_hasher_finalize)},
    {"blake3HasherFree", "(J)V", reinterpret_cast<void*>(blake3_hasher_free)},
    {"argon2idHashStr", "([BJJ)[B", reinterpret_cast<void*>(argon2id_hash_str)},
    {"argon2idVerifyStr", "([B[B)Z", reinterpret_cast<void*>(argon2id_verify_str)},
    {"argon2idDerive", "([B[BIJJ)[B", reinterpret_cast<void*>(argon2id_derive)},
};

}

bool register_hash(JNIEnv* env, jclass cls) {
    return register_methods(env, cls, kMethods, static_cast<int>(sizeof(kMethods) / sizeof(kMethods[0])));
}

}
