package cipherbird

/**
 * The JNI implementation of [NativeApi]. JNI_OnLoad in libcipherbird_jni.so
 * registers every method below by name and signature, so this class name and
 * these method names are kept by the consumer R8 rules.
 */
internal class Jni private constructor() : NativeApi {
    external override fun init(): Int
    external override fun version(): String
    external override fun randomBytes(n: Int): ByteArray
    external override fun secureEqual(a: ByteArray, b: ByteArray): Boolean

    external override fun sha256(msg: ByteArray): ByteArray
    external override fun hmacSha256(msg: ByteArray, key: ByteArray): ByteArray
    external override fun hmacSha256Verify(msg: ByteArray, mac: ByteArray, key: ByteArray): Boolean
    external override fun sha512(msg: ByteArray): ByteArray
    external override fun hmacSha512(msg: ByteArray, key: ByteArray): ByteArray
    external override fun hmacSha512Verify(msg: ByteArray, mac: ByteArray, key: ByteArray): Boolean
    external override fun hkdfDerive(ikm: ByteArray, salt: ByteArray, info: ByteArray, outLen: Int): ByteArray
    external override fun blake3(msg: ByteArray, outLen: Int): ByteArray
    external override fun blake3Keyed(msg: ByteArray, key: ByteArray, outLen: Int): ByteArray
    external override fun blake3DeriveKey(context: ByteArray, ikm: ByteArray, outLen: Int): ByteArray
    external override fun blake3HasherCreate(key: ByteArray?): Long
    external override fun blake3HasherUpdate(handle: Long, data: ByteArray): Boolean
    external override fun blake3HasherFinalize(handle: Long, outLen: Int): ByteArray
    external override fun blake3HasherFree(handle: Long)

    external override fun argon2idHashStr(password: ByteArray, ops: Long, mem: Long): ByteArray
    external override fun argon2idVerifyStr(password: ByteArray, phc: ByteArray): Boolean
    external override fun argon2idDerive(
        password: ByteArray,
        salt: ByteArray,
        keyLen: Int,
        ops: Long,
        mem: Long,
    ): ByteArray

    external override fun xchacha20Encrypt(pt: ByteArray, key: ByteArray, aad: ByteArray): ByteArray
    external override fun xchacha20Decrypt(ct: ByteArray, key: ByteArray, aad: ByteArray): ByteArray
    external override fun molecularSealWithKey(pt: ByteArray, key: ByteArray, aad: ByteArray): ByteArray
    external override fun molecularOpenWithKey(envelope: ByteArray, key: ByteArray, aad: ByteArray): ByteArray
    external override fun molecularSeal(
        pt: ByteArray,
        passphrase: ByteArray,
        aad: ByteArray,
        ops: Long,
        mem: Long,
    ): ByteArray
    external override fun molecularOpen(envelope: ByteArray, passphrase: ByteArray, aad: ByteArray): ByteArray

    external override fun streamEncCreate(key: ByteArray): Long
    external override fun streamEncHeader(handle: Long): ByteArray
    external override fun streamEncPush(handle: Long, pt: ByteArray, tag: Int): ByteArray
    external override fun streamEncFree(handle: Long)
    external override fun streamDecCreate(key: ByteArray, header: ByteArray): Long
    external override fun streamDecPull(handle: Long, ct: ByteArray, tagOut: IntArray): ByteArray
    external override fun streamDecFree(handle: Long)

    external override fun ed25519Keygen(): Array<ByteArray>
    external override fun ed25519KeygenFromSeed(seed: ByteArray): Array<ByteArray>
    external override fun ed25519Sign(msg: ByteArray, secretKey: ByteArray): ByteArray
    external override fun ed25519Verify(msg: ByteArray, sig: ByteArray, publicKey: ByteArray): Boolean
    external override fun hybridSigKeygen(): Array<ByteArray>
    external override fun hybridSigSign(msg: ByteArray, secretKey: ByteArray): ByteArray
    external override fun hybridSigVerify(msg: ByteArray, sig: ByteArray, publicKey: ByteArray): Boolean
    external override fun mlDsaKeygen(level: Int): Array<ByteArray>
    external override fun mlDsaSign(msg: ByteArray, secretKey: ByteArray, level: Int): ByteArray
    external override fun mlDsaVerify(msg: ByteArray, sig: ByteArray, publicKey: ByteArray, level: Int): Boolean

    external override fun x25519Keygen(): Array<ByteArray>
    external override fun x25519SharedSecret(ourSecret: ByteArray, theirPublic: ByteArray): ByteArray
    external override fun hybridKemKeygen(): Array<ByteArray>
    external override fun hybridKemEncapsulate(publicKey: ByteArray): Array<ByteArray>
    external override fun hybridKemDecapsulate(ciphertext: ByteArray, secretKey: ByteArray): ByteArray
    external override fun mlKemKeygen(level: Int): Array<ByteArray>
    external override fun mlKemEncapsulate(publicKey: ByteArray, level: Int): Array<ByteArray>
    external override fun mlKemDecapsulate(ciphertext: ByteArray, secretKey: ByteArray, level: Int): ByteArray

    external override fun zstdDecompress(src: ByteArray, maxOutput: Int, flags: Int): ByteArray

    internal companion object {
        /** The process wide instance; loading the libraries the first time it is read. */
        val instance: Jni by lazy {
            System.loadLibrary("cipherbird_c")
            System.loadLibrary("cipherbird_jni")
            Jni()
        }
    }
}
