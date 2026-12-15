package cipherbird

import java.io.Closeable

/**
 * CipherBird for Android, over JNI. The same names and shapes as the JVM
 * binding (`bridge/bindings/cipherbird-jvm`), which Android cannot use because
 * ART has no `java.lang.foreign`.
 *
 * Construction loads `libcipherbird_c.so` (the engine) and
 * `libcipherbird_jni.so` (this glue) from the app's native libraries and
 * initialises the engine; it is cheap after the first time and every instance
 * shares the one engine. All methods are safe from any thread.
 *
 * Every input is copied into native memory for the call and that copy is
 * wiped afterwards; every native result is copied out and then wiped and
 * freed by the engine. Results that hold secrets (secret keys, shared
 * secrets, plaintexts) live on the Java heap from then on: overwrite them with
 * `fill(0)` when done. Engine failures raise [CipherBirdException], whose
 * [CipherBirdException.status] is one of the [CipherBirdStatus] codes;
 * arguments that are wrong before the call raise [IllegalArgumentException].
 * The `*Verify` and [secureEqual] checks return false when the check does not
 * hold or an argument is malformed, and throw only when the check could not
 * be made at all.
 */
public class CipherBird internal constructor(private val native: NativeApi) {
    /** Loads and initialises the native engine bundled in the AAR. */
    public constructor() : this(Jni.instance)

    init {
        init()
    }

    /**
     * A public key and its secret key, as raw bytes. Closing it overwrites the
     * secret key with zeros, so `use {}` wipes it when the block ends.
     *
     * @property publicKey the public key, safe to share
     * @property secretKey the secret key; keep it private
     */
    public class KeyPair(public val publicKey: ByteArray, public val secretKey: ByteArray) : Closeable {
        /** Overwrites [secretKey] with zeros. */
        override fun close() {
            secretKey.fill(0)
        }
    }

    /**
     * A KEM ciphertext for the recipient and the shared secret it carries.
     * Closing it overwrites the shared secret with zeros.
     *
     * @property ciphertext the ciphertext to send to the owner of the public key
     * @property sharedSecret the 32 byte shared secret, which the receiver recovers by decapsulating
     */
    public class Encaps(public val ciphertext: ByteArray, public val sharedSecret: ByteArray) : Closeable {
        /** Overwrites [sharedSecret] with zeros. */
        override fun close() {
            sharedSecret.fill(0)
        }
    }

    /**
     * Initialises the engine. Called by the constructor; calling it again is harmless.
     *
     * @throws CipherBirdException when the engine cannot start
     */
    public fun init() {
        val status = native.init()
        if (status != CipherBirdStatus.OK) throw CipherBirdException(status, "cipherbird: engine initialisation failed")
    }

    /** The engine's version string. */
    public fun version(): String = native.version()

    /** [n] bytes from the operating system's secure random source. */
    public fun randomBytes(n: Int): ByteArray {
        Checks.nonNegative(n, "random length")
        return native.randomBytes(n)
    }

    /** Constant time equality of [a] and [b]. Different lengths are unequal. */
    public fun secureEqual(a: ByteArray, b: ByteArray): Boolean = native.secureEqual(a, b)

    /** SHA-256 of [msg], 32 bytes. */
    public fun sha256(msg: ByteArray): ByteArray = native.sha256(msg)

    /** SHA-512 of [msg], 64 bytes. */
    public fun sha512(msg: ByteArray): ByteArray = native.sha512(msg)

    /** HMAC-SHA256 of [msg] under [key], which is at least 32 bytes. */
    public fun hmacSha256(msg: ByteArray, key: ByteArray): ByteArray {
        Checks.atLeast(key, Checks.HMAC_MIN_KEY_BYTES, "HMAC-SHA256 key")
        return native.hmacSha256(msg, key)
    }

    /** True when [mac] is the HMAC-SHA256 of [msg] under [key], compared in constant time. */
    public fun hmacSha256Verify(msg: ByteArray, mac: ByteArray, key: ByteArray): Boolean =
        native.hmacSha256Verify(msg, mac, key)

    /** HMAC-SHA512 of [msg] under [key], 64 bytes. */
    public fun hmacSha512(msg: ByteArray, key: ByteArray): ByteArray = native.hmacSha512(msg, key)

    /** True when [mac] is the HMAC-SHA512 of [msg] under [key], compared in constant time. */
    public fun hmacSha512Verify(msg: ByteArray, mac: ByteArray, key: ByteArray): Boolean =
        native.hmacSha512Verify(msg, mac, key)

    /**
     * HKDF-SHA256 (RFC 5869), extract then expand: [outLen] bytes of key
     * material from [ikm], with an optional [salt] and context [info].
     *
     * @throws IllegalArgumentException when [outLen] is not positive
     * @throws CipherBirdException with [CipherBirdStatus.ARGUMENT] when [outLen] is over 8160
     */
    public fun hkdfDerive(ikm: ByteArray, salt: ByteArray = EMPTY, info: ByteArray = EMPTY, outLen: Int = KEY_BYTES): ByteArray {
        Checks.positive(outLen, "HKDF output length")
        return native.hkdfDerive(ikm, salt, info, outLen)
    }

    /** BLAKE3 of [msg], [outLen] bytes (32 by default; longer is the extendable output). */
    public fun blake3(msg: ByteArray, outLen: Int = HASH_BYTES): ByteArray {
        Checks.positive(outLen, "BLAKE3 output length")
        return native.blake3(msg, outLen)
    }

    /** Keyed BLAKE3 (a MAC) of [msg] under a 32 byte [key]. */
    public fun blake3Keyed(msg: ByteArray, key: ByteArray, outLen: Int = HASH_BYTES): ByteArray {
        Checks.size(key, Checks.KEY_BYTES, "BLAKE3 key")
        Checks.positive(outLen, "BLAKE3 output length")
        return native.blake3Keyed(msg, key, outLen)
    }

    /** BLAKE3 key derivation from [ikm] under the domain string [context]. */
    public fun blake3DeriveKey(context: String, ikm: ByteArray, outLen: Int = KEY_BYTES): ByteArray {
        Checks.positive(outLen, "BLAKE3 output length")
        val ctx = Checks.utf8(context, "BLAKE3 context")
        return native.blake3DeriveKey(ctx, ikm, outLen)
    }

    /** A new incremental BLAKE3 hasher; keyed when [key] (32 bytes) is given. Close it when done. */
    public fun blake3Hasher(key: ByteArray? = null): Blake3Hasher {
        if (key != null) Checks.size(key, Checks.KEY_BYTES, "BLAKE3 key")
        return Blake3Hasher(native, native.blake3HasherCreate(key))
    }

    /** An Argon2id PHC string (`$argon2id$v=19$...`) for [password] at [ops] passes and [mem] bytes. */
    public fun argon2idHashStr(password: String, ops: Long, mem: Long): String =
        wiped(Checks.utf8(password, "password")) { argon2idHashStr(it, ops, mem) }

    /** [argon2idHashStr] for a password held as UTF-8 bytes. */
    public fun argon2idHashStr(password: ByteArray, ops: Long, mem: Long): String {
        Checks.text(password, "password")
        Checks.costs(ops, mem)
        return String(native.argon2idHashStr(password, ops, mem), Charsets.UTF_8)
    }

    /** True when [password] matches the PHC string [phc]. */
    public fun argon2idVerifyStr(password: String, phc: String): Boolean =
        wiped(Checks.utf8(password, "password")) { argon2idVerifyStr(it, phc) }

    /** [argon2idVerifyStr] for a password held as UTF-8 bytes. */
    public fun argon2idVerifyStr(password: ByteArray, phc: String): Boolean {
        Checks.text(password, "password")
        return native.argon2idVerifyStr(password, Checks.utf8(phc, "PHC string"))
    }

    /** A [keyLen] byte key stretched from [password] and [salt] with Argon2id. */
    public fun argon2idDerive(password: String, salt: ByteArray, keyLen: Int, ops: Long, mem: Long): ByteArray =
        wiped(Checks.utf8(password, "password")) { argon2idDerive(it, salt, keyLen, ops, mem) }

    /** [argon2idDerive] for a password held as UTF-8 bytes. */
    public fun argon2idDerive(password: ByteArray, salt: ByteArray, keyLen: Int, ops: Long, mem: Long): ByteArray {
        Checks.text(password, "password")
        Checks.positive(keyLen, "Argon2id key length")
        Checks.costs(ops, mem)
        return native.argon2idDerive(password, salt, keyLen, ops, mem)
    }

    /**
     * XChaCha20-Poly1305 under a 32 byte [key] with a random nonce, binding
     * [aad]: nonce (24 bytes), ciphertext and tag (16 bytes).
     *
     * @throws IllegalArgumentException when [key] is not 32 bytes
     */
    public fun xchacha20Encrypt(pt: ByteArray, key: ByteArray, aad: ByteArray = EMPTY): ByteArray {
        Checks.size(key, Checks.KEY_BYTES, "XChaCha20-Poly1305 key")
        return native.xchacha20Encrypt(pt, key, aad)
    }

    /**
     * Opens [xchacha20Encrypt] output.
     *
     * @throws CipherBirdException with [CipherBirdStatus.VERIFY] for a wrong key, wrong [aad] or any change
     */
    public fun xchacha20Decrypt(ct: ByteArray, key: ByteArray, aad: ByteArray = EMPTY): ByteArray {
        Checks.size(key, Checks.KEY_BYTES, "XChaCha20-Poly1305 key")
        return native.xchacha20Decrypt(ct, key, aad)
    }

    /** MolecularVault seal under a 32 byte full entropy master [key]. */
    public fun molecularSealWithKey(pt: ByteArray, key: ByteArray, aad: ByteArray = EMPTY): ByteArray {
        Checks.size(key, Checks.KEY_BYTES, "MolecularVault key")
        return native.molecularSealWithKey(pt, key, aad)
    }

    /** Opens [molecularSealWithKey] output. */
    public fun molecularOpenWithKey(ct: ByteArray, key: ByteArray, aad: ByteArray = EMPTY): ByteArray {
        Checks.size(key, Checks.KEY_BYTES, "MolecularVault key")
        return native.molecularOpenWithKey(ct, key, aad)
    }

    /**
     * MolecularVault seal under [passphrase], stretched by Argon2id at [ops]
     * passes and [mem] bytes. Both costs are required and must be positive:
     * the engine's own default is libsodium's SENSITIVE preset (1 GiB), more
     * memory than a watch or a 32-bit phone can give one call.
     */
    public fun molecularSeal(pt: ByteArray, passphrase: String, ops: Long, mem: Long, aad: ByteArray = EMPTY): ByteArray =
        wiped(Checks.utf8(passphrase, "passphrase")) { molecularSeal(pt, it, ops, mem, aad) }

    /** [molecularSeal] for a passphrase held as UTF-8 bytes. */
    public fun molecularSeal(pt: ByteArray, passphrase: ByteArray, ops: Long, mem: Long, aad: ByteArray = EMPTY): ByteArray {
        Checks.text(passphrase, "passphrase")
        Checks.explicitCosts(ops, mem)
        return native.molecularSeal(pt, passphrase, aad, ops, mem)
    }

    /** Opens [molecularSeal] output. */
    public fun molecularOpen(envelope: ByteArray, passphrase: String, aad: ByteArray = EMPTY): ByteArray =
        wiped(Checks.utf8(passphrase, "passphrase")) { molecularOpen(envelope, it, aad) }

    /** [molecularOpen] for a passphrase held as UTF-8 bytes. */
    public fun molecularOpen(envelope: ByteArray, passphrase: ByteArray, aad: ByteArray = EMPTY): ByteArray {
        Checks.text(passphrase, "passphrase")
        return native.molecularOpen(envelope, passphrase, aad)
    }

    /** A SecretStream encryptor under a 32 byte [key]. Close it when done. */
    public fun secretStreamEncryptor(key: ByteArray): SecretStreamEncryptor {
        Checks.size(key, Checks.KEY_BYTES, "SecretStream key")
        return SecretStreamEncryptor(native, native.streamEncCreate(key))
    }

    /** A SecretStream decryptor for a 32 byte [key] and the encryptor's 24 byte [header]. Close it when done. */
    public fun secretStreamDecryptor(key: ByteArray, header: ByteArray): SecretStreamDecryptor {
        Checks.size(key, Checks.KEY_BYTES, "SecretStream key")
        Checks.size(header, Checks.STREAM_HEADER_BYTES, "SecretStream header")
        return SecretStreamDecryptor(native, native.streamDecCreate(key, header))
    }

    /** An X25519 key pair for Diffie-Hellman key agreement: both keys 32 bytes. */
    public fun x25519Keygen(): KeyPair = pair(native.x25519Keygen())

    /**
     * The 32 byte X25519 shared secret of [ourSecret] and [theirPublic]. Both
     * sides compute the same value; derive keys from it with [hkdfDerive].
     *
     * @throws IllegalArgumentException when a key is not 32 bytes
     * @throws CipherBirdException for a low-order public key
     */
    public fun x25519SharedSecret(ourSecret: ByteArray, theirPublic: ByteArray): ByteArray {
        Checks.size(ourSecret, Checks.KEY_BYTES, "X25519 secret key")
        Checks.size(theirPublic, Checks.KEY_BYTES, "X25519 public key")
        return native.x25519SharedSecret(ourSecret, theirPublic)
    }

    /** An Ed25519 key pair: public key 32 bytes, secret key 64 bytes. */
    public fun ed25519Keygen(): KeyPair = pair(native.ed25519Keygen())

    /** The Ed25519 key pair of a 32 byte [seed], deterministically. */
    public fun ed25519KeygenFromSeed(seed: ByteArray): KeyPair {
        Checks.size(seed, Checks.ED25519_SEED_BYTES, "Ed25519 seed")
        return pair(native.ed25519KeygenFromSeed(seed))
    }

    /** The 64 byte Ed25519 signature of [msg] under a 64 byte [secretKey]. */
    public fun ed25519Sign(msg: ByteArray, secretKey: ByteArray): ByteArray {
        Checks.size(secretKey, Checks.ED25519_SECRET_KEY_BYTES, "Ed25519 secret key")
        return native.ed25519Sign(msg, secretKey)
    }

    /** True when [sig] is a valid Ed25519 signature of [msg] under [publicKey]. */
    public fun ed25519Verify(msg: ByteArray, sig: ByteArray, publicKey: ByteArray): Boolean =
        native.ed25519Verify(msg, sig, publicKey)

    /** An Ed25519 + ML-DSA-65 key pair: a forgery needs breaking both families. */
    public fun hybridSigKeygen(): KeyPair = pair(native.hybridSigKeygen())

    /** The hybrid signature (Ed25519 || ML-DSA-65) of [msg]. */
    public fun hybridSigSign(msg: ByteArray, secretKey: ByteArray): ByteArray = native.hybridSigSign(msg, secretKey)

    /** True when both halves of the hybrid signature [sig] verify. */
    public fun hybridSigVerify(msg: ByteArray, sig: ByteArray, publicKey: ByteArray): Boolean =
        native.hybridSigVerify(msg, sig, publicKey)

    /** An ML-DSA key pair at [level]. */
    public fun mlDsaKeygen(level: MlDsaLevel = MlDsaLevel.ML_DSA_65): KeyPair = pair(native.mlDsaKeygen(level.value))

    /** The ML-DSA signature of [msg] (empty context). */
    public fun mlDsaSign(msg: ByteArray, secretKey: ByteArray, level: MlDsaLevel = MlDsaLevel.ML_DSA_65): ByteArray =
        native.mlDsaSign(msg, secretKey, level.value)

    /** True when [sig] is a valid ML-DSA signature of [msg] (empty context). */
    public fun mlDsaVerify(
        msg: ByteArray,
        sig: ByteArray,
        publicKey: ByteArray,
        level: MlDsaLevel = MlDsaLevel.ML_DSA_65,
    ): Boolean = native.mlDsaVerify(msg, sig, publicKey, level.value)

    /** An X25519 + ML-KEM-768 hybrid KEM key pair. */
    public fun hybridKemKeygen(): KeyPair = pair(native.hybridKemKeygen())

    /** Encapsulates a fresh 32 byte shared secret to the hybrid [publicKey]. */
    public fun hybridKemEncapsulate(publicKey: ByteArray): Encaps = encaps(native.hybridKemEncapsulate(publicKey))

    /** The 32 byte shared secret in the hybrid [ciphertext]. */
    public fun hybridKemDecapsulate(ciphertext: ByteArray, secretKey: ByteArray): ByteArray =
        native.hybridKemDecapsulate(ciphertext, secretKey)

    /** An ML-KEM key pair at [level]. */
    public fun mlKemKeygen(level: MlKemLevel = MlKemLevel.ML_KEM_768): KeyPair = pair(native.mlKemKeygen(level.value))

    /** Encapsulates a fresh shared secret to the ML-KEM [publicKey]. */
    public fun mlKemEncapsulate(publicKey: ByteArray, level: MlKemLevel = MlKemLevel.ML_KEM_768): Encaps =
        encaps(native.mlKemEncapsulate(publicKey, level.value))

    /** The shared secret in the ML-KEM [ciphertext]. */
    public fun mlKemDecapsulate(
        ciphertext: ByteArray,
        secretKey: ByteArray,
        level: MlKemLevel = MlKemLevel.ML_KEM_768,
    ): ByteArray = native.mlKemDecapsulate(ciphertext, secretKey, level.value)

    /**
     * Decompresses [src], zstd frames (RFC 8878), into at most [maxOutput]
     * bytes with the engine's bounded zstd decoder. With [oneFrame], [src]
     * must be exactly one zstd frame (no second frame, no skippable frame);
     * with [requireContentSize], every frame must declare its size. Every
     * header is checked before anything is decoded, so a frame that declares
     * more than [maxOutput] costs nothing. A frame that declares no size is
     * decoded into a buffer of at most [maxOutput] bytes, and no more than
     * its blocks can hold (128 KiB each). A cipherpack chunk body is
     * read with `oneFrame = true` and [maxOutput] set to the file's
     * `chunk_size`. A refused input raises [ZstdException] with the engine's
     * status and a message naming the reason.
     */
    public fun zstdDecompress(
        src: ByteArray,
        maxOutput: Int,
        oneFrame: Boolean = false,
        requireContentSize: Boolean = false,
    ): ByteArray {
        Checks.nonNegative(maxOutput, "zstd maximum output")
        val flags = (if (oneFrame) ZSTD_ONE_FRAME else 0) or (if (requireContentSize) ZSTD_REQUIRE_CONTENT_SIZE else 0)
        try {
            return native.zstdDecompress(src, maxOutput, flags)
        } catch (e: CipherBirdException) {
            val refusal = ZstdRefusal.of(e.status) ?: throw e
            throw ZstdException(refusal, e.status, e.message.orEmpty())
        }
    }

    private fun pair(parts: Array<ByteArray>): KeyPair = KeyPair(parts[0], parts[1])

    private fun encaps(parts: Array<ByteArray>): Encaps = Encaps(parts[0], parts[1])

    private inline fun <T> wiped(bytes: ByteArray, block: (ByteArray) -> T): T =
        try {
            block(bytes)
        } finally {
            bytes.fill(0)
        }

    /** Sizes of the values this class takes and returns. */
    public companion object {
        /** Bytes in a default BLAKE3 or SHA-256 digest. */
        public const val HASH_BYTES: Int = 32

        /** Bytes in a symmetric key (XChaCha20-Poly1305, SecretStream, MolecularVault master). */
        public const val KEY_BYTES: Int = 32

        /** Bytes in a SecretStream header. */
        public const val SECRET_STREAM_HEADER_BYTES: Int = 24

        /** Bytes a SecretStream chunk adds to its plaintext (tag byte and MAC). */
        public const val SECRET_STREAM_CHUNK_OVERHEAD: Int = 17

        private const val ZSTD_ONE_FRAME: Int = 1
        private const val ZSTD_REQUIRE_CONTENT_SIZE: Int = 2

        private val EMPTY = ByteArray(0)
    }
}
