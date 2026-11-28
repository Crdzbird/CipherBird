package cipherbird

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/** Every wrong argument is refused in Kotlin, before any native call is made. */
class ArgumentChecksTest {
    private val native = FakeNative()
    private val cb = CipherBird(native)
    private val key = ByteArray(32)

    private fun refused(block: () -> Unit) {
        val before = native.calls.size
        assertThrows(IllegalArgumentException::class.java) { block() }
        assertEquals("a refused call must not reach native code", before, native.calls.size)
    }

    @Test
    fun randomLengthMustNotBeNegative() = refused { cb.randomBytes(-1) }

    @Test
    fun blake3OutputLengthMustBePositive() {
        refused { cb.blake3(byteArrayOf(), 0) }
        refused { cb.blake3Keyed(byteArrayOf(), key, -1) }
        refused { cb.blake3DeriveKey("ctx", byteArrayOf(), 0) }
    }

    @Test
    fun blake3KeysAreThirtyTwoBytes() {
        refused { cb.blake3Keyed(byteArrayOf(), ByteArray(31)) }
        refused { cb.blake3Keyed(byteArrayOf(), ByteArray(33)) }
        refused { cb.blake3Hasher(ByteArray(16)) }
    }

    @Test
    fun blake3ContextMustNotHoldNul() = refused { cb.blake3DeriveKey("a\u0000b", byteArrayOf(1)) }

    @Test
    fun hmacKeyIsAtLeastThirtyTwoBytes() = refused { cb.hmacSha256(byteArrayOf(), ByteArray(31)) }

    @Test
    fun aeadKeysAreThirtyTwoBytes() {
        refused { cb.xchacha20Encrypt(byteArrayOf(), ByteArray(31)) }
        refused { cb.xchacha20Decrypt(byteArrayOf(), ByteArray(33)) }
        refused { cb.molecularSealWithKey(byteArrayOf(), ByteArray(16)) }
        refused { cb.molecularOpenWithKey(byteArrayOf(), ByteArray(0)) }
    }

    @Test
    fun secretStreamKeyAndHeaderSizesAreChecked() {
        refused { cb.secretStreamEncryptor(ByteArray(31)) }
        refused { cb.secretStreamDecryptor(ByteArray(31), ByteArray(24)) }
        refused { cb.secretStreamDecryptor(key, ByteArray(23)) }
        refused { cb.secretStreamDecryptor(key, ByteArray(25)) }
    }

    @Test
    fun ed25519SeedAndSecretKeySizesAreChecked() {
        refused { cb.ed25519KeygenFromSeed(ByteArray(31)) }
        refused { cb.ed25519Sign(byteArrayOf(), ByteArray(32)) }
    }

    @Test
    fun passwordsMustNotHoldNul() {
        refused { cb.argon2idHashStr("pass\u0000word", 2, 8L shl 20) }
        refused { cb.argon2idHashStr(byteArrayOf(1, 0, 2), 2, 8L shl 20) }
        refused { cb.argon2idVerifyStr("pass\u0000", "\$argon2id\$") }
        refused { cb.argon2idVerifyStr("pass", "\$argon2id\u0000") }
        refused { cb.argon2idDerive("a\u0000", ByteArray(16), 32, 2, 8L shl 20) }
        refused { cb.molecularSeal(byteArrayOf(), "pass\u0000phrase", 2, 8L shl 20) }
        refused { cb.molecularOpen(byteArrayOf(), byteArrayOf(0)) }
    }

    @Test
    fun argon2idCostsMustNotBeNegative() {
        refused { cb.argon2idHashStr("password", -1, 8L shl 20) }
        refused { cb.argon2idHashStr("password", 2, -1) }
        refused { cb.argon2idDerive("password", ByteArray(16), 32, 2, -1) }
        refused { cb.molecularSeal(byteArrayOf(), "passphrase", -1, 8L shl 20) }
    }

    @Test
    fun molecularSealRefusesTheEngineDefaultCosts() {
        refused { cb.molecularSeal(byteArrayOf(), "passphrase", 0, 8L shl 20) }
        refused { cb.molecularSeal(byteArrayOf(), "passphrase", 2, 0) }
        refused { cb.molecularSeal(byteArrayOf(), byteArrayOf(1), 0, 0) }
    }

    @Test
    fun argon2idKeyLengthMustBePositive() = refused { cb.argon2idDerive("password", ByteArray(16), 0, 2, 8L shl 20) }
}
