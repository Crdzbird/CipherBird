package cipherbird

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** The SHA-512, HMAC-SHA512, HKDF and X25519 calls, and the closeable key holders. */
class AdditionsTest {
    private val native = FakeNative()
    private val cb = CipherBird(native)

    @Test
    fun sha512AndHmacSha512ForwardTheirInputs() {
        val msg = byteArrayOf(1)
        val key = ByteArray(64)
        cb.sha512(msg)
        assertSame(msg, native.lastArguments[0])
        cb.hmacSha512(msg, key)
        assertSame(key, native.lastArguments[1])
        assertTrue(cb.hmacSha512Verify(msg, byteArrayOf(2), key))
        assertEquals(listOf("init", "sha512", "hmacSha512", "hmacSha512Verify"), native.calls)
    }

    @Test
    fun hkdfDefaultsToAThirtyTwoByteKeyAndRefusesANonPositiveLength() {
        cb.hkdfDerive(byteArrayOf(1))
        assertEquals(32, native.lastArguments[3])
        assertEquals(0, (native.lastArguments[1] as ByteArray).size)
        val before = native.calls.size
        assertThrows(IllegalArgumentException::class.java) { cb.hkdfDerive(byteArrayOf(1), outLen = 0) }
        assertEquals(before, native.calls.size)
    }

    @Test
    fun x25519KeysAreCheckedBeforeTheNativeCall() {
        val pair = cb.x25519Keygen()
        assertArrayEquals(byteArrayOf(4), pair.publicKey)
        val before = native.calls.size
        assertThrows(IllegalArgumentException::class.java) { cb.x25519SharedSecret(ByteArray(31), ByteArray(32)) }
        assertThrows(IllegalArgumentException::class.java) { cb.x25519SharedSecret(ByteArray(32), ByteArray(33)) }
        assertEquals(before, native.calls.size)
        cb.x25519SharedSecret(ByteArray(32), ByteArray(32))
        assertEquals("x25519SharedSecret", native.calls.last())
    }

    @Test
    fun closingKeyHoldersWipesOnlyTheSecret() {
        val pair = CipherBird.KeyPair(byteArrayOf(1, 2), byteArrayOf(3, 4))
        pair.use { }
        assertArrayEquals(byteArrayOf(1, 2), pair.publicKey)
        assertArrayEquals(byteArrayOf(0, 0), pair.secretKey)
        val encaps = CipherBird.Encaps(byteArrayOf(5), byteArrayOf(6, 7))
        encaps.close()
        assertArrayEquals(byteArrayOf(5), encaps.ciphertext)
        assertArrayEquals(byteArrayOf(0, 0), encaps.sharedSecret)
    }
}
