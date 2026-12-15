#include "jni_support.hpp"

#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace cbjni {
namespace {

jclass g_cipherbird_exception = nullptr;
jmethodID g_cipherbird_exception_init = nullptr;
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

/** Copies msg into safe as printable ASCII, at most kMaxMessage bytes. False when msg is empty. */
bool ascii_copy(const char* msg, char (&safe)[kMaxMessage + 1]) {
    std::size_t n = 0;
    if (msg != nullptr) {
        for (; msg[n] != '\0' && n < kMaxMessage; ++n) {
            auto c = static_cast<unsigned char>(msg[n]);
            safe[n] = (c >= 0x20 && c < 0x7f) ? static_cast<char>(c) : '?';
        }
    }
    safe[n] = '\0';
    return n > 0;
}

void throw_with(JNIEnv* env, jclass cls, const char* msg) {
    if (env->ExceptionCheck()) return;
    char safe[kMaxMessage + 1];
    env->ThrowNew(cls, ascii_copy(msg, safe) ? safe : "cipherbird: operation failed");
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
    if (g_cipherbird_exception != nullptr) {
        g_cipherbird_exception_init = env->GetMethodID(g_cipherbird_exception, "<init>", "(ILjava/lang/String;)V");
    }
    g_illegal_argument = global_class(env, "java/lang/IllegalArgumentException");
    g_illegal_state = global_class(env, "java/lang/IllegalStateException");
    g_null_pointer = global_class(env, "java/lang/NullPointerException");
    g_out_of_memory = global_class(env, "java/lang/OutOfMemoryError");
    return g_cipherbird_exception != nullptr && g_cipherbird_exception_init != nullptr && g_illegal_argument != nullptr &&
           g_illegal_state != nullptr && g_null_pointer != nullptr && g_out_of_memory != nullptr;
}

void throw_cipherbird(JNIEnv* env, CryptoStatus status, const char* msg) {
    if (env->ExceptionCheck()) return;
    char safe[kMaxMessage + 1];
    if (!ascii_copy(msg, safe)) std::snprintf(safe, sizeof safe, "cipherbird: %s", cipherbird_status_name(status));
    jstring text = env->NewStringUTF(safe);
    if (text == nullptr) return;
    auto error = static_cast<jthrowable>(
        env->NewObject(g_cipherbird_exception, g_cipherbird_exception_init, static_cast<jint>(status), text));
    env->DeleteLocalRef(text);
    if (error == nullptr) return;
    env->Throw(error);
    env->DeleteLocalRef(error);
}

void throw_status(JNIEnv* env, CryptoStatus status) {
    char message[kMaxMessage + 1];
    ascii_copy(cipherbird_last_error(), message);
    throw_cipherbird(env, status, message);
}

bool check(JNIEnv* env, CryptoStatus status) {
    if (status == CIPHERBIRD_OK) return true;
    throw_status(env, status);
    return false;
}

jboolean holds(JNIEnv* env, CryptoStatus status) {
    switch (status) {
        case CIPHERBIRD_OK:
            return JNI_TRUE;
        case CIPHERBIRD_E_VERIFY:
        case CIPHERBIRD_E_ARGUMENT:
        case CIPHERBIRD_E_FORMAT:
            return JNI_FALSE;
        default:
            throw_status(env, status);
            return JNI_FALSE;
    }
}

void throw_argument(JNIEnv* env, const char* msg) { throw_with(env, g_illegal_argument, msg); }

void throw_state(JNIEnv* env, const char* msg) { throw_with(env, g_illegal_state, msg); }

jbyteArray to_array(JNIEnv* env, const std::uint8_t* data, std::size_t len) {
    if (len > static_cast<std::size_t>(INT_MAX)) {
        throw_cipherbird(env, CIPHERBIRD_E_LIMIT, "cipherbird: result does not fit a Java array");
        return nullptr;
    }
    jbyteArray out = env->NewByteArray(static_cast<jsize>(len));
    if (out == nullptr) return nullptr;
    if (len > 0) {
        env->SetByteArrayRegion(out, 0, static_cast<jsize>(len), reinterpret_cast<const jbyte*>(data));
    }
    return out;
}

jbyteArray take(JNIEnv* env, CryptoStatus status, CryptoBuffer& buf) {
    if (!check(env, status)) return nullptr;
    jbyteArray out = to_array(env, buf.data, buf.len);
    cipherbird_buffer_free(&buf);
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

jobjectArray take_pair(JNIEnv* env, CryptoStatus status, CryptoKeyPair& kp) {
    if (!check(env, status)) return nullptr;
    jbyteArray pub = to_array(env, kp.public_key.data, kp.public_key.len);
    jbyteArray sec = pub == nullptr ? nullptr : to_array(env, kp.secret_key.data, kp.secret_key.len);
    cipherbird_keypair_free(&kp);
    return pair_array(env, pub, sec);
}

jobjectArray take_encaps(JNIEnv* env, CryptoStatus status, CryptoKemEncapsResult& r) {
    if (!check(env, status)) return nullptr;
    jbyteArray ct = to_array(env, r.ciphertext.data, r.ciphertext.len);
    jbyteArray ss = ct == nullptr ? nullptr : to_array(env, r.shared_secret.data, r.shared_secret.len);
    cipherbird_kem_encaps_free(&r);
    return pair_array(env, ct, ss);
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
