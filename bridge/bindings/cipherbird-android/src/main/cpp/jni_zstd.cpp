#include "jni_support.hpp"

namespace cbjni {
namespace {

/**
 * cipherbird_zstd_decompress. Returns the output, or throws
 * cipherbird.CipherBirdException with the engine's status and message, which
 * the Kotlin side turns into a ZstdException naming the refusal.
 */
jbyteArray zstd_decompress(JNIEnv* env, jobject, jbyteArray src, jint max_output, jint flags) {
    if (max_output < 0) {
        throw_argument(env, "cipherbird: zstd maximum output must not be negative");
        return nullptr;
    }
    Bytes s(env, src);
    if (!s.ok()) return nullptr;
    CryptoBuffer out{};
    const CryptoStatus status = cipherbird_zstd_decompress(s.data(), s.size(), static_cast<std::size_t>(max_output),
                                                           static_cast<std::uint32_t>(flags), &out);
    return take(env, status, out);
}

const JNINativeMethod kMethods[] = {
    {"zstdDecompress", "([BII)[B", reinterpret_cast<void*>(zstd_decompress)},
};

}

bool register_zstd(JNIEnv* env, jclass cls) {
    return register_methods(env, cls, kMethods, static_cast<int>(sizeof(kMethods) / sizeof(kMethods[0])));
}

}
