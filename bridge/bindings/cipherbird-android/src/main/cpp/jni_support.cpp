#include "jni_support.hpp"

#include <climits>
#include <cstdint>
#include <cstdlib>
#include <cstring>

namespace cbjni {
namespace {

jclass g_cipherbird_exception = nullptr;
jclass g_illegal_argument = nullptr;
jclass g_illegal_state = nullptr;
jclass g_null_pointer = nullptr;
jclass g_out_of_memory = nullptr;

constexpr std::size_t kMaxMessage = 512;

jclass global_class(JNIEnv* env, const char* name) {
    jclass local = env->FindClass(name);
    if (local == nullptr) return nullptr;
    auto global = static_cast<jclass>(env->NewGlobalRef(local));
    env->DeleteLocalRef(local);
    return global;
}

void throw_with(JNIEnv* env, jclass cls, const char* msg) {
    if (env->ExceptionCheck()) return;
    char safe[kMaxMessage + 1];
    std::size_t n = 0;
    if (msg != nullptr) {
        for (; msg[n] != '\0' && n < kMaxMessage; ++n) {
            auto c = static_cast<unsigned char>(msg[n]);
            safe[n] = (c >= 0x20 && c < 0x7f) ? static_cast<char>(c) : '?';
        }
    }
    safe[n] = '\0';
    env->ThrowNew(cls, n == 0 ? "cipherbird: operation failed" : safe);
}

}

void wipe(void* p, std::size_t n) noexcept {
    volatile auto* v = static_cast<volatile unsigned char*>(p);
    while (n-- > 0) *v++ = 0;
}

Bytes::Bytes(JNIEnv* env, jbyteArray array, bool nul_terminate) {
    if (array == nullptr) {
        env->ThrowNew(g_null_pointer, "cipherbird: byte array is null");
        return;
    }
    const jsize length = env->GetArrayLength(array);
    len_ = static_cast<std::size_t>(length);
    cap_ = len_ + (nul_terminate ? 1 : 0);
    if (cap_ == 0) cap_ = 1;
    buf_ = static_cast<std::uint8_t*>(std::malloc(cap_));
    if (buf_ == nullptr) {
        env->ThrowNew(g_out_of_memory, "cipherbird: no memory for an argument copy");
        return;
    }
    std::memset(buf_, 0, cap_);
    if (length > 0) {
        env->GetByteArrayRegion(array, 0, length, reinterpret_cast<jbyte*>(buf_));
        if (env->ExceptionCheck()) return;
    }
    if (nul_terminate && std::memchr(buf_, 0, len_) != nullptr) {
        throw_argument(env, "cipherbird: text argument contains a NUL byte");
        return;
    }
    ok_ = true;
}

Bytes::~Bytes() {
    if (buf_ != nullptr) {
        wipe(buf_, cap_);
        std::free(buf_);
    }
}

bool cache_classes(JNIEnv* env) {
    g_cipherbird_exception = global_class(env, "cipherbird/CipherBirdException");
    g_illegal_argument = global_class(env, "java/lang/IllegalArgumentException");
    g_illegal_state = global_class(env, "java/lang/IllegalStateException");
    g_null_pointer = global_class(env, "java/lang/NullPointerException");
    g_out_of_memory = global_class(env, "java/lang/OutOfMemoryError");
    return g_cipherbird_exception != nullptr && g_illegal_argument != nullptr &&
           g_illegal_state != nullptr && g_null_pointer != nullptr && g_out_of_memory != nullptr;
}

void throw_cipherbird(JNIEnv* env, const char* msg) { throw_with(env, g_cipherbird_exception, msg); }

void throw_argument(JNIEnv* env, const char* msg) { throw_with(env, g_illegal_argument, msg); }

void throw_state(JNIEnv* env, const char* msg) { throw_with(env, g_illegal_state, msg); }

jbyteArray to_array(JNIEnv* env, const std::uint8_t* data, std::size_t len) {
    if (len > static_cast<std::size_t>(INT_MAX)) {
        throw_cipherbird(env, "cipherbird: result does not fit a Java array");
        return nullptr;
    }
    jbyteArray out = env->NewByteArray(static_cast<jsize>(len));
    if (out == nullptr) return nullptr;
    if (len > 0) {
        env->SetByteArrayRegion(out, 0, static_cast<jsize>(len), reinterpret_cast<const jbyte*>(data));
    }
    return out;
}

jbyteArray take(JNIEnv* env, CryptoBufferResult r) {
    jbyteArray out = nullptr;
    if (r.error != nullptr) {
        throw_cipherbird(env, r.error);
        cipherbird_str_free(r.error);
    } else {
        out = to_array(env, r.buf.data, r.buf.len);
    }
    cipherbird_buffer_free(&r.buf);
    return out;
}

jobjectArray pair_array(JNIEnv* env, jbyteArray first, jbyteArray second) {
    if (first == nullptr || second == nullptr) return nullptr;
    jclass byte_array = env->GetObjectClass(first);
    jobjectArray out = env->NewObjectArray(2, byte_array, nullptr);
    env->DeleteLocalRef(byte_array);
    if (out == nullptr) return nullptr;
    env->SetObjectArrayElement(out, 0, first);
    env->SetObjectArrayElement(out, 1, second);
    return out;
}

jobjectArray take_pair(JNIEnv* env, CryptoKeyPair kp, const char* what) {
    jobjectArray out = nullptr;
    if (kp.public_key.data == nullptr || kp.public_key.len == 0 ||
        kp.secret_key.data == nullptr || kp.secret_key.len == 0) {
        throw_cipherbird(env, what);
    } else {
        jbyteArray pub = to_array(env, kp.public_key.data, kp.public_key.len);
        jbyteArray sec = pub == nullptr ? nullptr : to_array(env, kp.secret_key.data, kp.secret_key.len);
        out = pair_array(env, pub, sec);
    }
    cipherbird_keypair_free(&kp);
    return out;
}

jobjectArray take_encaps(JNIEnv* env, CryptoKemEncapsResult r, char* error, const char* what) {
    jobjectArray out = nullptr;
    if (error != nullptr) {
        throw_cipherbird(env, error);
    } else if (r.ciphertext.data == nullptr || r.ciphertext.len == 0 ||
               r.shared_secret.data == nullptr || r.shared_secret.len == 0) {
        throw_cipherbird(env, what);
    } else {
        jbyteArray ct = to_array(env, r.ciphertext.data, r.ciphertext.len);
        jbyteArray ss = ct == nullptr ? nullptr : to_array(env, r.shared_secret.data, r.shared_secret.len);
        out = pair_array(env, ct, ss);
    }
    if (error != nullptr) cipherbird_str_free(error);
    cipherbird_kem_encaps_free(&r);
    return out;
}

bool valid_costs(JNIEnv* env, jlong ops, jlong mem) {
    if (ops < 0 || mem < 0) {
        throw_argument(env, "cipherbird: Argon2id costs must not be negative");
        return false;
    }
    if (static_cast<unsigned long long>(mem) > static_cast<unsigned long long>(SIZE_MAX)) {
        throw_argument(env, "cipherbird: Argon2id memory does not fit this ABI");
        return false;
    }
    return true;
}

bool register_methods(JNIEnv* env, jclass cls, const JNINativeMethod* methods, int count) {
    return env->RegisterNatives(cls, methods, count) == JNI_OK;
}

}
