package cipherbird

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Known answers for the calls added in 2.0.0, on the device through the JNI
 * binding: SHA-512 (FIPS 180), HMAC-SHA512 (RFC 4231 case 6), HKDF-SHA256
 * (RFC 5869 case 1) and X25519 (RFC 7748 section 6.1).
 */
@RunWith(AndroidJUnit4::class)
class AdditionsKnownAnswerTest {
    private val cb = CipherBird()
    private val hex = Vectors::hex

    @Test
    fun sha512() {
        assertEquals(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a" +
                "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            Vectors.toHex(cb.sha512("abc".toByteArray())),
        )
    }

    @Test
    fun hmacSha512Rfc4231Case6() {
        val key = ByteArray(131) { 0xaa.toByte() }
        val msg = "Test Using Larger Than Block-Size Key - Hash Key First".toByteArray()
        val mac = cb.hmacSha512(msg, key)
        assertEquals(
            "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352" +
                "6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
            Vectors.toHex(mac),
        )
        assertTrue(cb.hmacSha512Verify(msg, mac, key))
        mac[0] = (mac[0].toInt() xor 1).toByte()
        assertFalse(cb.hmacSha512Verify(msg, mac, key))
    }

    @Test
    fun hkdfRfc5869Case1() {
        val okm = cb.hkdfDerive(
            ByteArray(22) { 0x0b },
            hex("000102030405060708090a0b0c"),
            hex("f0f1f2f3f4f5f6f7f8f9"),
            42,
        )
        assertEquals(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
            Vectors.toHex(okm),
        )
    }

    @Test
    fun x25519Rfc7748() {
        val alice = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        val bob = hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        val alicePublic = hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        val bobPublic = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        val shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        assertEquals(shared, Vectors.toHex(cb.x25519SharedSecret(alice, bobPublic)))
        assertEquals(shared, Vectors.toHex(cb.x25519SharedSecret(bob, alicePublic)))
        cb.x25519Keygen().use { a ->
            cb.x25519Keygen().use { b ->
                assertArrayEquals(
                    cb.x25519SharedSecret(a.secretKey, b.publicKey),
                    cb.x25519SharedSecret(b.secretKey, a.publicKey),
                )
            }
        }
    }
}
