package cipherbird

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** Valid arguments reach the native layer unchanged, and results come back in the right shape. */
class ForwardingTest {
    private val native = FakeNative()
    private val cb = CipherBird(native)

    @Test
    fun constructionInitialisesTheEngine() {
        assertEquals(listOf("init"), native.calls)
    }

    @Test
    fun aFailedInitialisationIsAnException() {
        val failing = FakeNative().apply { initResult = -1 }
        assertThrows(CipherBirdException::class.java) { CipherBird(failing) }
    }

    @Test
    fun defaultsAreThirtyTwoByteOutputs() {
        cb.blake3(byteArrayOf(9))
        assertEquals(32, native.lastArguments[1])
        cb.blake3DeriveKey("ctx", byteArrayOf(9))
        assertEquals(32, native.lastArguments[2])
    }

    @Test
    fun inputsArePassedByReference() {
        val msg = byteArrayOf(1, 2)
        val key = ByteArray(32)
        val aad = byteArrayOf(3)
        cb.xchacha20Encrypt(msg, key, aad)
        assertSame(msg, native.lastArguments[0])
        assertSame(key, native.lastArguments[1])
        assertSame(aad, native.lastArguments[2])
    }

    @Test
    fun textIsSentAsUtf8WithoutTerminator() {
        cb.blake3DeriveKey("cl\u00e9", byteArrayOf())
        assertArrayEquals(byteArrayOf(0x63, 0x6c, 0xc3.toByte(), 0xa9.toByte()), native.lastArguments[0] as ByteArray)
    }

    @Test
    fun passwordCopiesAreWipedAfterTheCall() {
        assertEquals("\$argon2id\$fake", cb.argon2idHashStr("secret", 2, 8L shl 20))
        val sent = native.lastArguments[0] as ByteArray
        assertEquals(6, sent.size)
        assertTrue(sent.all { it == 0.toByte() })

        cb.molecularSeal(byteArrayOf(1), "passphrase", 2, 8L shl 20)
        assertTrue((native.lastArguments[1] as ByteArray).all { it == 0.toByte() })
    }

    @Test
    fun parameterSetsMapToTheCAbiLevels() {
        cb.mlKemKeygen(MlKemLevel.ML_KEM_512)
        assertEquals(0, native.lastArguments[0])
        cb.mlKemDecapsulate(byteArrayOf(), byteArrayOf())
        assertEquals(1, native.lastArguments[2])
        cb.mlDsaVerify(byteArrayOf(), byteArrayOf(), byteArrayOf(), MlDsaLevel.ML_DSA_87)
        assertEquals(2, native.lastArguments[3])
    }

    @Test
    fun keyPairsAndEncapsulationsKeepTheirOrder() {
        val kp = cb.hybridKemKeygen()
        assertArrayEquals(byteArrayOf(4), kp.publicKey)
        assertArrayEquals(byteArrayOf(5), kp.secretKey)
        val e = cb.hybridKemEncapsulate(byteArrayOf(7))
        assertArrayEquals(byteArrayOf(4), e.ciphertext)
        assertArrayEquals(byteArrayOf(5), e.sharedSecret)
    }

    @Test
    fun emptyInputsAreAccepted() {
        cb.randomBytes(0)
        cb.sha256(byteArrayOf())
        cb.ed25519Verify(byteArrayOf(), byteArrayOf(), byteArrayOf())
        assertEquals(listOf("init", "randomBytes", "sha256", "ed25519Verify"), native.calls)
    }
}
