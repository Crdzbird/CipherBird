#include "jni_support.hpp"

/**
 * Registers every native method of cipherbird.Jni. This is the only symbol
 * libcipherbird_jni.so exports; the methods themselves stay hidden.
 */
extern "C" JNIEXPORT jint JNI_OnLoad(JavaVM* vm, void*) {
    JNIEnv* env = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) return JNI_ERR;
    if (!cbjni::cache_classes(env)) return JNI_ERR;
    jclass cls = env->FindClass("cipherbird/Jni");
    if (cls == nullptr) return JNI_ERR;
    const bool ok = cbjni::register_hash(env, cls) && cbjni::register_aead(env, cls) &&
                    cbjni::register_sign(env, cls) && cbjni::register_kem(env, cls) &&
                    cbjni::register_zstd(env, cls);
    env->DeleteLocalRef(cls);
    return ok ? JNI_VERSION_1_6 : JNI_ERR;
}
