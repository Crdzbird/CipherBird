package cipherbird

/**
 * A [NativeApi] that records each call by name and the arguments it saw, and
 * returns fixed placeholder results. No native code runs.
 */
internal class FakeNative : NativeApi {
    val calls = mutableListOf<String>()
    var lastArguments: List<Any?> = emptyList()
    val freed: MutableList<Long> = java.util.Collections.synchronizedList(mutableListOf())
    var initResult = 0
    var hasherUpdateResult = true
    var pulledTag = 0
    var failHeader = false
    var zstdStatus = CipherBirdStatus.OK

    private fun record(name: String, vararg args: Any?): ByteArray {
        calls += name
        lastArguments = args.toList()
        return byteArrayOf(1, 2, 3)
    }

    private fun pair(name: String, vararg args: Any?): Array<ByteArray> {
        record(name, *args)
        return arrayOf(byteArrayOf(4), byteArrayOf(5))
    }

    override fun init(): Int = initResult.also { calls += "init" }
    override fun version(): String = "fake".also { calls += "version" }
    override fun randomBytes(n: Int) = record("randomBytes", n)
    override fun secureEqual(a: ByteArray, b: ByteArray) = record("secureEqual", a, b).isNotEmpty()

    override fun sha256(msg: ByteArray) = record("sha256", msg)
    override fun hmacSha256(msg: ByteArray, key: ByteArray) = record("hmacSha256", msg, key)
    override fun hmacSha256Verify(msg: ByteArray, mac: ByteArray, key: ByteArray) =
        record("hmacSha256Verify", msg, mac, key).isNotEmpty()
    override fun sha512(msg: ByteArray) = record("sha512", msg)
    override fun hmacSha512(msg: ByteArray, key: ByteArray) = record("hmacSha512", msg, key)
    override fun hmacSha512Verify(msg: ByteArray, mac: ByteArray, key: ByteArray) =
        record("hmacSha512Verify", msg, mac, key).isNotEmpty()
    override fun hkdfDerive(ikm: ByteArray, salt: ByteArray, info: ByteArray, outLen: Int) =
        record("hkdfDerive", ikm, salt, info, outLen)
    override fun blake3(msg: ByteArray, outLen: Int) = record("blake3", msg, outLen)
    override fun blake3Keyed(msg: ByteArray, key: ByteArray, outLen: Int) = record("blake3Keyed", msg, key, outLen)
    override fun blake3DeriveKey(context: ByteArray, ikm: ByteArray, outLen: Int) =
        record("blake3DeriveKey", context, ikm, outLen)
    override fun blake3HasherCreate(key: ByteArray?): Long = 11L.also { record("blake3HasherCreate", key) }
    override fun blake3HasherUpdate(handle: Long, data: ByteArray): Boolean {
        record("blake3HasherUpdate", handle, data)
        return hasherUpdateResult
    }
    override fun blake3HasherFinalize(handle: Long, outLen: Int) = record("blake3HasherFinalize", handle, outLen)
    override fun blake3HasherFree(handle: Long) {
        record("blake3HasherFree", handle)
        freed += handle
    }

    override fun argon2idHashStr(password: ByteArray, ops: Long, mem: Long): ByteArray {
        record("argon2idHashStr", password, ops, mem)
        return "\$argon2id\$fake".toByteArray()
    }
    override fun argon2idVerifyStr(password: ByteArray, phc: ByteArray) =
        record("argon2idVerifyStr", password, phc).isNotEmpty()
    override fun argon2idDerive(password: ByteArray, salt: ByteArray, keyLen: Int, ops: Long, mem: Long) =
        record("argon2idDerive", password, salt, keyLen, ops, mem)

    override fun xchacha20Encrypt(pt: ByteArray, key: ByteArray, aad: ByteArray) =
        record("xchacha20Encrypt", pt, key, aad)
    override fun xchacha20Decrypt(ct: ByteArray, key: ByteArray, aad: ByteArray) =
        record("xchacha20Decrypt", ct, key, aad)
    override fun molecularSealWithKey(pt: ByteArray, key: ByteArray, aad: ByteArray) =
        record("molecularSealWithKey", pt, key, aad)
    override fun molecularOpenWithKey(envelope: ByteArray, key: ByteArray, aad: ByteArray) =
        record("molecularOpenWithKey", envelope, key, aad)
    override fun molecularSeal(pt: ByteArray, passphrase: ByteArray, aad: ByteArray, ops: Long, mem: Long) =
        record("molecularSeal", pt, passphrase, aad, ops, mem)
    override fun molecularOpen(envelope: ByteArray, passphrase: ByteArray, aad: ByteArray) =
        record("molecularOpen", envelope, passphrase, aad)

    override fun streamEncCreate(key: ByteArray): Long = 21L.also { record("streamEncCreate", key) }
    override fun streamEncHeader(handle: Long): ByteArray {
        record("streamEncHeader", handle)
        if (failHeader) throw CipherBirdException("header failed")
        return ByteArray(Checks.STREAM_HEADER_BYTES)
    }
    override fun streamEncPush(handle: Long, pt: ByteArray, tag: Int) = record("streamEncPush", handle, pt, tag)
    override fun streamEncFree(handle: Long) {
        record("streamEncFree", handle)
        freed += handle
    }
    override fun streamDecCreate(key: ByteArray, header: ByteArray): Long =
        31L.also { record("streamDecCreate", key, header) }
    override fun streamDecPull(handle: Long, ct: ByteArray, tagOut: IntArray): ByteArray {
        tagOut[0] = pulledTag
        return record("streamDecPull", handle, ct)
    }
    override fun streamDecFree(handle: Long) {
        record("streamDecFree", handle)
        freed += handle
    }

    override fun ed25519Keygen() = pair("ed25519Keygen")
    override fun ed25519KeygenFromSeed(seed: ByteArray) = pair("ed25519KeygenFromSeed", seed)
    override fun ed25519Sign(msg: ByteArray, secretKey: ByteArray) = record("ed25519Sign", msg, secretKey)
    override fun ed25519Verify(msg: ByteArray, sig: ByteArray, publicKey: ByteArray) =
        record("ed25519Verify", msg, sig, publicKey).isNotEmpty()
    override fun hybridSigKeygen() = pair("hybridSigKeygen")
    override fun hybridSigSign(msg: ByteArray, secretKey: ByteArray) = record("hybridSigSign", msg, secretKey)
    override fun hybridSigVerify(msg: ByteArray, sig: ByteArray, publicKey: ByteArray) =
        record("hybridSigVerify", msg, sig, publicKey).isNotEmpty()
    override fun mlDsaKeygen(level: Int) = pair("mlDsaKeygen", level)
    override fun mlDsaSign(msg: ByteArray, secretKey: ByteArray, level: Int) = record("mlDsaSign", msg, secretKey, level)
    override fun mlDsaVerify(msg: ByteArray, sig: ByteArray, publicKey: ByteArray, level: Int) =
        record("mlDsaVerify", msg, sig, publicKey, level).isNotEmpty()

    override fun x25519Keygen() = pair("x25519Keygen")
    override fun x25519SharedSecret(ourSecret: ByteArray, theirPublic: ByteArray) =
        record("x25519SharedSecret", ourSecret, theirPublic)
    override fun hybridKemKeygen() = pair("hybridKemKeygen")
    override fun hybridKemEncapsulate(publicKey: ByteArray) = pair("hybridKemEncapsulate", publicKey)
    override fun hybridKemDecapsulate(ciphertext: ByteArray, secretKey: ByteArray) =
        record("hybridKemDecapsulate", ciphertext, secretKey)
    override fun mlKemKeygen(level: Int) = pair("mlKemKeygen", level)
    override fun mlKemEncapsulate(publicKey: ByteArray, level: Int) = pair("mlKemEncapsulate", publicKey, level)
    override fun mlKemDecapsulate(ciphertext: ByteArray, secretKey: ByteArray, level: Int) =
        record("mlKemDecapsulate", ciphertext, secretKey, level)

    override fun zstdDecompress(src: ByteArray, maxOutput: Int, flags: Int): ByteArray {
        val out = record("zstdDecompress", src, maxOutput, flags)
        if (zstdStatus != CipherBirdStatus.OK) throw CipherBirdException(zstdStatus, "fake zstd refusal")
        return out
    }
}
