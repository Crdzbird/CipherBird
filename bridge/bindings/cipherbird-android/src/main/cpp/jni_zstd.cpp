#include "jni_support.hpp"

namespace cbjni {
namespace {

/**
 * cipherbird_zstd_decompress. Writes the engine's return code to code_out[0]
 * and returns the output, or null when the code is not CIPHERBIRD_ZSTD_OK, so
 * the Kotlin side turns each refusal into its own ZstdRefusal.
 */
jbyteArray zstd_decompress(JNIEnv* env, jobject, jbyteArray src, jint max_output, jint flags,
                           jintArray code_out) {
    if (max_output < 0) {
        throw_argument(env, "cipherbird: zstd maximum output must not be negative");
        return nullptr;
    }
    if (code_out == nullptr || env->GetArrayLength(code_out) < 1) {
        throw_argument(env, "cipherbird: zstd needs a code slot");
        return nullptr;
    }
    Bytes s(env, src);
    if (!s.ok()) return nullptr;
    CryptoBuffer out{nullptr, 0};
    const jint code = cipherbird_zstd_decompress(s.data(), s.size(), static_cast<std::size_t>(max_output),
                                                 static_cast<std::uint32_t>(flags), &out);
    env->SetIntArrayRegion(code_out, 0, 1, &code);
    if (code != CIPHERBIRD_ZSTD_OK) return nullptr;
    jbyteArray result = to_array(env, out.data, out.len);
    cipherbird_buffer_free(&out);
    return result;
}

const JNINativeMethod kMethods[] = {
    {"zstdDecompress", "([BII[I)[B", reinterpret_cast<void*>(zstd_decompress)},
};

}

bool register_zstd(JNIEnv* env, jclass cls) {
    return register_methods(env, cls, kMethods, static_cast<int>(sizeof(kMethods) / sizeof(kMethods[0])));
}

}
