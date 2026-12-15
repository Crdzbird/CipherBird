#pragma once

#include <jni.h>

#include <cstddef>
#include <cstdint>

#include "cipherbird_c.h"

namespace cbjni {

/** Overwrites n bytes at p with zeros in a way the compiler keeps. */
void wipe(void* p, std::size_t n) noexcept;

/**
 * A native copy of a Java byte array, made with GetByteArrayRegion so no
 * pinned Java memory is handed to the engine. The copy is wiped and freed
 * when this object goes out of scope. With nul_terminate the copy carries
 * one extra zero byte, for the engine's const char* parameters.
 */
class Bytes {
public:
    Bytes(JNIEnv* env, jbyteArray array, bool nul_terminate = false);
    ~Bytes();
    Bytes(const Bytes&) = delete;
    Bytes& operator=(const Bytes&) = delete;

    bool ok() const noexcept { return ok_; }
    const std::uint8_t* data() const noexcept { return buf_; }
    std::size_t size() const noexcept { return len_; }
    const char* c_str() const noexcept { return reinterpret_cast<const char*>(buf_); }

private:
    std::uint8_t* buf_ = nullptr;
    std::size_t len_ = 0;
    std::size_t cap_ = 0;
    bool ok_ = false;
};

/** Caches global references to the exception classes. False on failure. */
bool cache_classes(JNIEnv* env);

/** Throws cipherbird.CipherBirdException with status and an ASCII-safe copy of msg. */
void throw_cipherbird(JNIEnv* env, CryptoStatus status, const char* msg);

/**
 * Throws cipherbird.CipherBirdException for a failed engine call: status and
 * cipherbird_last_error(). Call it right after that call, on the same thread,
 * before any other engine call replaces the message.
 */
void throw_status(JNIEnv* env, CryptoStatus status);

/** True when status is CIPHERBIRD_OK; otherwise throws it and returns false. */
bool check(JNIEnv* env, CryptoStatus status);

/**
 * The result of a check function: JNI_TRUE for CIPHERBIRD_OK, JNI_FALSE for
 * CIPHERBIRD_E_VERIFY and for a malformed argument (E_ARGUMENT, E_FORMAT),
 * as before ABI v4. Any other status throws and returns JNI_FALSE.
 */
jboolean holds(JNIEnv* env, CryptoStatus status);

/** Throws java.lang.IllegalArgumentException. */
void throw_argument(JNIEnv* env, const char* msg);

/** Throws java.lang.IllegalStateException. */
void throw_state(JNIEnv* env, const char* msg);

/** A new Java byte array holding len bytes from data, or null with an exception pending. */
jbyteArray to_array(JNIEnv* env, const std::uint8_t* data, std::size_t len);

/** Converts the buffer of a call that returned status into a byte array, throwing on failure. Frees buf. */
jbyteArray take(JNIEnv* env, CryptoStatus status, CryptoBuffer& buf);

/** Converts the key pair of a call that returned status into {publicKey, secretKey}, throwing on failure. Frees kp. */
jobjectArray take_pair(JNIEnv* env, CryptoStatus status, CryptoKeyPair& kp);

/** Converts the encapsulation of a call that returned status into {ciphertext, sharedSecret}. Frees r. */
jobjectArray take_encaps(JNIEnv* env, CryptoStatus status, CryptoKemEncapsResult& r);

/** A two element byte[][] of first and second, or null with an exception pending. */
jobjectArray pair_array(JNIEnv* env, jbyteArray first, jbyteArray second);

/** True when ops and mem are valid Argon2id costs for this ABI, else throws. */
bool valid_costs(JNIEnv* env, jlong ops, jlong mem);

/** Registers the natives of one source file on the cipherbird.Jni class. */
bool register_methods(JNIEnv* env, jclass cls, const JNINativeMethod* methods, int count);

bool register_hash(JNIEnv* env, jclass cls);
bool register_aead(JNIEnv* env, jclass cls);
bool register_sign(JNIEnv* env, jclass cls);
bool register_kem(JNIEnv* env, jclass cls);
bool register_zstd(JNIEnv* env, jclass cls);

}
