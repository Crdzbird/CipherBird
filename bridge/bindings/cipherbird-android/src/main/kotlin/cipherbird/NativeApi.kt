package cipherbird

/**
 * The calls CipherBird makes into native code, one per C ABI function. [Jni]
 * is the real implementation; unit tests supply a fake so the argument checks
 * and handle lifecycles can run on a plain JVM.
 *
 * Key pairs and encapsulations come back as two element arrays,
 * {publicKey, secretKey} and {ciphertext, sharedSecret}, so the native side
 * never constructs Kotlin objects. Text arguments are UTF-8 bytes without a
 * terminator; the native side adds it.
 *
 * A failed engine call raises [CipherBirdException] carrying the engine's
 * status and its message, read on the calling thread right after the call.
 * The boolean checks return true for CIPHERBIRD_OK, false for
 * CIPHERBIRD_E_VERIFY and for a malformed argument (E_ARGUMENT, E_FORMAT),
 * and raise [CipherBirdException] for any other status.
 */
internal interface NativeApi {
    fun init(): Int
    fun version(): String
    fun randomBytes(n: Int): ByteArray
    fun secureEqual(a: ByteArray, b: ByteArray): Boolean

    fun sha256(msg: ByteArray): ByteArray
    fun hmacSha256(msg: ByteArray, key: ByteArray): ByteArray
    fun hmacSha256Verify(msg: ByteArray, mac: ByteArray, key: ByteArray): Boolean
    fun sha512(msg: ByteArray): ByteArray
    fun hmacSha512(msg: ByteArray, key: ByteArray): ByteArray
    fun hmacSha512Verify(msg: ByteArray, mac: ByteArray, key: ByteArray): Boolean
    fun hkdfDerive(ikm: ByteArray, salt: ByteArray, info: ByteArray, outLen: Int): ByteArray
    fun blake3(msg: ByteArray, outLen: Int): ByteArray
    fun blake3Keyed(msg: ByteArray, key: ByteArray, outLen: Int): ByteArray
    fun blake3DeriveKey(context: ByteArray, ikm: ByteArray, outLen: Int): ByteArray
    fun blake3HasherCreate(key: ByteArray?): Long
    fun blake3HasherUpdate(handle: Long, data: ByteArray): Boolean
    fun blake3HasherFinalize(handle: Long, outLen: Int): ByteArray
    fun blake3HasherFree(handle: Long)

    fun argon2idHashStr(password: ByteArray, ops: Long, mem: Long): ByteArray
    fun argon2idVerifyStr(password: ByteArray, phc: ByteArray): Boolean
    fun argon2idDerive(password: ByteArray, salt: ByteArray, keyLen: Int, ops: Long, mem: Long): ByteArray

    fun xchacha20Encrypt(pt: ByteArray, key: ByteArray, aad: ByteArray): ByteArray
    fun xchacha20Decrypt(ct: ByteArray, key: ByteArray, aad: ByteArray): ByteArray
    fun molecularSealWithKey(pt: ByteArray, key: ByteArray, aad: ByteArray): ByteArray
    fun molecularOpenWithKey(envelope: ByteArray, key: ByteArray, aad: ByteArray): ByteArray
    fun molecularSeal(pt: ByteArray, passphrase: ByteArray, aad: ByteArray, ops: Long, mem: Long): ByteArray
    fun molecularOpen(envelope: ByteArray, passphrase: ByteArray, aad: ByteArray): ByteArray

    fun streamEncCreate(key: ByteArray): Long
    fun streamEncHeader(handle: Long): ByteArray
    fun streamEncPush(handle: Long, pt: ByteArray, tag: Int): ByteArray
    fun streamEncFree(handle: Long)
    fun streamDecCreate(key: ByteArray, header: ByteArray): Long
    fun streamDecPull(handle: Long, ct: ByteArray, tagOut: IntArray): ByteArray
    fun streamDecFree(handle: Long)

    fun ed25519Keygen(): Array<ByteArray>
    fun ed25519KeygenFromSeed(seed: ByteArray): Array<ByteArray>
    fun ed25519Sign(msg: ByteArray, secretKey: ByteArray): ByteArray
    fun ed25519Verify(msg: ByteArray, sig: ByteArray, publicKey: ByteArray): Boolean
    fun hybridSigKeygen(): Array<ByteArray>
    fun hybridSigSign(msg: ByteArray, secretKey: ByteArray): ByteArray
    fun hybridSigVerify(msg: ByteArray, sig: ByteArray, publicKey: ByteArray): Boolean
    fun mlDsaKeygen(level: Int): Array<ByteArray>
    fun mlDsaSign(msg: ByteArray, secretKey: ByteArray, level: Int): ByteArray
    fun mlDsaVerify(msg: ByteArray, sig: ByteArray, publicKey: ByteArray, level: Int): Boolean

    fun x25519Keygen(): Array<ByteArray>
    fun x25519SharedSecret(ourSecret: ByteArray, theirPublic: ByteArray): ByteArray
    fun hybridKemKeygen(): Array<ByteArray>
    fun hybridKemEncapsulate(publicKey: ByteArray): Array<ByteArray>
    fun hybridKemDecapsulate(ciphertext: ByteArray, secretKey: ByteArray): ByteArray
    fun mlKemKeygen(level: Int): Array<ByteArray>
    fun mlKemEncapsulate(publicKey: ByteArray, level: Int): Array<ByteArray>
    fun mlKemDecapsulate(ciphertext: ByteArray, secretKey: ByteArray, level: Int): ByteArray

    /** The decompressed output; a refusal raises [CipherBirdException] with the engine's status. */
    fun zstdDecompress(src: ByteArray, maxOutput: Int, flags: Int): ByteArray
}
