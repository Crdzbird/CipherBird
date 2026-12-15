#include "jni_support.hpp"

namespace cbjni {
namespace {

constexpr std::size_t kStreamKeyBytes = 32;
constexpr std::size_t kStreamHeaderBytes = 24;

template <typename Handle>
Handle handle_of(jlong h) { return reinterpret_cast<Handle>(static_cast<std::intptr_t>(h)); }

jlong to_handle(void* p) { return static_cast<jlong>(reinterpret_cast<std::intptr_t>(p)); }

using AeadFn = CryptoStatus (*)(const std::uint8_t*, std::size_t, const std::uint8_t*, std::size_t,
                                const std::uint8_t*, std::size_t, CryptoBuffer*);

jbyteArray aead(JNIEnv* env, AeadFn fn, jbyteArray data, jbyteArray key, jbyteArray aad) {
    Bytes d(env, data);
    if (!d.ok()) return nullptr;
    Bytes k(env, key);
    if (!k.ok()) return nullptr;
    Bytes a(env, aad);
    if (!a.ok()) return nullptr;
    CryptoBuffer out{};
    const CryptoStatus status = fn(d.data(), d.size(), k.data(), k.size(), a.data(), a.size(), &out);
    return take(env, status, out);
}

jbyteArray xchacha20_encrypt(JNIEnv* env, jobject, jbyteArray pt, jbyteArray key, jbyteArray aad) {
    return aead(env, cipherbird_xchacha20_encrypt, pt, key, aad);
}

jbyteArray xchacha20_decrypt(JNIEnv* env, jobject, jbyteArray ct, jbyteArray key, jbyteArray aad) {
    return aead(env, cipherbird_xchacha20_decrypt, ct, key, aad);
}

jbyteArray molecular_seal_with_key(JNIEnv* env, jobject, jbyteArray pt, jbyteArray key, jbyteArray aad) {
    return aead(env, cipherbird_molecular_seal_with_key, pt, key, aad);
}

jbyteArray molecular_open_with_key(JNIEnv* env, jobject, jbyteArray env_bytes, jbyteArray key, jbyteArray aad) {
    return aead(env, cipherbird_molecular_open_with_key, env_bytes, key, aad);
}

jbyteArray molecular_seal(JNIEnv* env, jobject, jbyteArray pt, jbyteArray passphrase, jbyteArray aad, jlong ops,
                          jlong mem) {
    if (!valid_costs(env, ops, mem)) return nullptr;
    Bytes d(env, pt);
    if (!d.ok()) return nullptr;
    Bytes p(env, passphrase, true);
    if (!p.ok()) return nullptr;
    Bytes a(env, aad);
    if (!a.ok()) return nullptr;
    CryptoBuffer out{};
    const CryptoStatus status = cipherbird_molecular_seal(d.data(), d.size(), p.c_str(), a.data(), a.size(),
                                                          static_cast<std::uint64_t>(ops),
                                                          static_cast<std::size_t>(mem), &out);
    return take(env, status, out);
}

jbyteArray molecular_open(JNIEnv* env, jobject, jbyteArray envelope, jbyteArray passphrase, jbyteArray aad) {
    Bytes e(env, envelope);
    if (!e.ok()) return nullptr;
    Bytes p(env, passphrase, true);
    if (!p.ok()) return nullptr;
    Bytes a(env, aad);
    if (!a.ok()) return nullptr;
    CryptoBuffer out{};
    const CryptoStatus status = cipherbird_molecular_open(e.data(), e.size(), p.c_str(), a.data(), a.size(), &out);
    return take(env, status, out);
}

jlong stream_enc_create(JNIEnv* env, jobject, jbyteArray key) {
    Bytes k(env, key);
    if (!k.ok()) return 0;
    if (k.size() != kStreamKeyBytes) {
        throw_argument(env, "cipherbird: a SecretStream key is 32 bytes");
        return 0;
    }
    CryptoStreamEncHandle h = nullptr;
    if (!check(env, cipherbird_stream_enc_create(k.data(), &h))) return 0;
    return to_handle(h);
}

jbyteArray stream_enc_header(JNIEnv* env, jobject, jlong h) {
    if (h == 0) {
        throw_state(env, "cipherbird: SecretStream encryptor is closed");
        return nullptr;
    }
    CryptoBuffer out{};
    const CryptoStatus status = cipherbird_stream_enc_header(handle_of<CryptoStreamEncHandle>(h), &out);
    return take(env, status, out);
}

jbyteArray stream_enc_push(JNIEnv* env, jobject, jlong h, jbyteArray pt, jint tag) {
    if (h == 0) {
        throw_state(env, "cipherbird: SecretStream encryptor is closed");
        return nullptr;
    }
    if (tag < 0 || tag > 3) {
        throw_argument(env, "cipherbird: SecretStream tag is 0 to 3");
        return nullptr;
    }
    Bytes d(env, pt);
    if (!d.ok()) return nullptr;
    CryptoBuffer out{};
    const CryptoStatus status = cipherbird_stream_enc_push(handle_of<CryptoStreamEncHandle>(h), d.data(), d.size(),
                                                           static_cast<std::uint8_t>(tag), &out);
    return take(env, status, out);
}

void stream_enc_free(JNIEnv*, jobject, jlong h) { cipherbird_stream_enc_free(handle_of<CryptoStreamEncHandle>(h)); }

jlong stream_dec_create(JNIEnv* env, jobject, jbyteArray key, jbyteArray header) {
    Bytes k(env, key);
    if (!k.ok()) return 0;
    Bytes hd(env, header);
    if (!hd.ok()) return 0;
    if (k.size() != kStreamKeyBytes) {
        throw_argument(env, "cipherbird: a SecretStream key is 32 bytes");
        return 0;
    }
    if (hd.size() != kStreamHeaderBytes) {
        throw_argument(env, "cipherbird: a SecretStream header is 24 bytes");
        return 0;
    }
    CryptoStreamDecHandle h = nullptr;
    if (!check(env, cipherbird_stream_dec_create(k.data(), hd.data(), &h))) return 0;
    return to_handle(h);
}

jbyteArray stream_dec_pull(JNIEnv* env, jobject, jlong h, jbyteArray ct, jintArray tag_out) {
    if (h == 0) {
        throw_state(env, "cipherbird: SecretStream decryptor is closed");
        return nullptr;
    }
    if (tag_out == nullptr || env->GetArrayLength(tag_out) < 1) {
        throw_argument(env, "cipherbird: tag holder must have one element");
        return nullptr;
    }
    Bytes d(env, ct);
    if (!d.ok()) return nullptr;
    std::uint8_t tag = 0;
    CryptoBuffer plain{};
    const CryptoStatus status =
        cipherbird_stream_dec_pull(handle_of<CryptoStreamDecHandle>(h), d.data(), d.size(), &tag, &plain);
    jbyteArray out = take(env, status, plain);
    if (out != nullptr) {
        const jint value = tag;
        env->SetIntArrayRegion(tag_out, 0, 1, &value);
    }
    return out;
}

void stream_dec_free(JNIEnv*, jobject, jlong h) { cipherbird_stream_dec_free(handle_of<CryptoStreamDecHandle>(h)); }

const JNINativeMethod kMethods[] = {
    {"xchacha20Encrypt", "([B[B[B)[B", reinterpret_cast<void*>(xchacha20_encrypt)},
    {"xchacha20Decrypt", "([B[B[B)[B", reinterpret_cast<void*>(xchacha20_decrypt)},
    {"molecularSealWithKey", "([B[B[B)[B", reinterpret_cast<void*>(molecular_seal_with_key)},
    {"molecularOpenWithKey", "([B[B[B)[B", reinterpret_cast<void*>(molecular_open_with_key)},
    {"molecularSeal", "([B[B[BJJ)[B", reinterpret_cast<void*>(molecular_seal)},
    {"molecularOpen", "([B[B[B)[B", reinterpret_cast<void*>(molecular_open)},
    {"streamEncCreate", "([B)J", reinterpret_cast<void*>(stream_enc_create)},
    {"streamEncHeader", "(J)[B", reinterpret_cast<void*>(stream_enc_header)},
    {"streamEncPush", "(J[BI)[B", reinterpret_cast<void*>(stream_enc_push)},
    {"streamEncFree", "(J)V", reinterpret_cast<void*>(stream_enc_free)},
    {"streamDecCreate", "([B[B)J", reinterpret_cast<void*>(stream_dec_create)},
    {"streamDecPull", "(J[B[I)[B", reinterpret_cast<void*>(stream_dec_pull)},
    {"streamDecFree", "(J)V", reinterpret_cast<void*>(stream_dec_free)},
};

}

bool register_aead(JNIEnv* env, jclass cls) {
    return register_methods(env, cls, kMethods, static_cast<int>(sizeof(kMethods) / sizeof(kMethods[0])));
}

}
