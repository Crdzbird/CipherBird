package cipherbird

import android.os.Build
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Round trips and refusals through the binding on the device, for the
 * operations ojo's facade uses: random, hybrid KEM, hybrid and Ed25519
 * signatures, XChaCha20-Poly1305, SecretStream, MolecularVault, Argon2id.
 */
@RunWith(AndroidJUnit4::class)
class EngineTest {
    private val cb = CipherBird()

    @Test
    fun engineLoadsOnThisAbi() {
        assertTrue(cb.version().isNotEmpty())
        android.util.Log.i("CipherBirdTest", "engine ${cb.version()} on ${Build.SUPPORTED_ABIS.joinToString()} " +
            "process64=${android.os.Process.is64Bit()}")
    }

    @Test
    fun randomBytesAndSecureEqual() {
        assertEquals(0, cb.randomBytes(0).size)
        val a = cb.randomBytes(64)
        val b = cb.randomBytes(64)
        assertEquals(64, a.size)
        assertFalse(cb.secureEqual(a, b))
        assertTrue(cb.secureEqual(a, a.copyOf()))
        assertFalse(cb.secureEqual(a, a.copyOf(63)))
    }

    @Test
    fun hybridKemRoundTrip() {
        val kp = cb.hybridKemKeygen()
        val e = cb.hybridKemEncapsulate(kp.publicKey)
        assertEquals(32, e.sharedSecret.size)
        assertArrayEquals(e.sharedSecret, cb.hybridKemDecapsulate(e.ciphertext, kp.secretKey))
        val other = cb.hybridKemKeygen()
        assertFalse(e.sharedSecret.contentEquals(runCatching { cb.hybridKemDecapsulate(e.ciphertext, other.secretKey) }.getOrDefault(ByteArray(0))))
        assertThrows(CipherBirdException::class.java) { cb.hybridKemEncapsulate(ByteArray(10)) }
    }

    @Test
    fun mlKemRoundTrip() {
        for (level in MlKemLevel.entries) {
            val kp = cb.mlKemKeygen(level)
            val e = cb.mlKemEncapsulate(kp.publicKey, level)
            assertArrayEquals(level.name, e.sharedSecret, cb.mlKemDecapsulate(e.ciphertext, kp.secretKey, level))
        }
    }

    @Test
    fun hybridSignatureRoundTrip() {
        val kp = cb.hybridSigKeygen()
        val msg = "ledger block".toByteArray()
        val sig = cb.hybridSigSign(msg, kp.secretKey)
        assertTrue(cb.hybridSigVerify(msg, sig, kp.publicKey))
        assertFalse(cb.hybridSigVerify("ledger blocK".toByteArray(), sig, kp.publicKey))
        val ed = sig.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        assertFalse("a broken Ed25519 half must fail", cb.hybridSigVerify(msg, ed, kp.publicKey))
        val pq = sig.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
        assertFalse("a broken ML-DSA half must fail", cb.hybridSigVerify(msg, pq, kp.publicKey))
        assertFalse(cb.hybridSigVerify(msg, sig.copyOf(sig.size - 1), kp.publicKey))
    }

    @Test
    fun ed25519AndMlDsaRoundTrip() {
        val ed = cb.ed25519Keygen()
        assertEquals(32, ed.publicKey.size)
        assertEquals(64, ed.secretKey.size)
        assertTrue(cb.ed25519Verify(byteArrayOf(1), cb.ed25519Sign(byteArrayOf(1), ed.secretKey), ed.publicKey))
        for (level in MlDsaLevel.entries) {
            val kp = cb.mlDsaKeygen(level)
            val sig = cb.mlDsaSign(byteArrayOf(7), kp.secretKey, level)
            assertTrue(level.name, cb.mlDsaVerify(byteArrayOf(7), sig, kp.publicKey, level))
        }
    }

    @Test
    fun xchacha20Poly1305() {
        val key = cb.randomBytes(32)
        val aad = "device-id".toByteArray()
        val pt = "alert payload".toByteArray()
        val ct = cb.xchacha20Encrypt(pt, key, aad)
        assertEquals(24 + pt.size + 16, ct.size)
        assertArrayEquals(pt, cb.xchacha20Decrypt(ct, key, aad))
        assertArrayEquals(ByteArray(0), cb.xchacha20Decrypt(cb.xchacha20Encrypt(ByteArray(0), key), key))
        assertThrows(CipherBirdException::class.java) { cb.xchacha20Decrypt(ct, cb.randomBytes(32), aad) }
        assertThrows(CipherBirdException::class.java) { cb.xchacha20Decrypt(ct, key, "other".toByteArray()) }
        val forged = ct.copyOf().also { it[30] = (it[30].toInt() xor 1).toByte() }
        assertThrows(CipherBirdException::class.java) { cb.xchacha20Decrypt(forged, key, aad) }
        assertThrows(CipherBirdException::class.java) { cb.xchacha20Decrypt(ByteArray(10), key, aad) }
    }

    @Test
    fun secretStreamRoundTripAndRefusals() {
        val key = cb.randomBytes(32)
        val chunks = listOf(ByteArray(0), cb.randomBytes(1), cb.randomBytes(64 * 1024))
        val header: ByteArray
        val sealed = mutableListOf<ByteArray>()
        cb.secretStreamEncryptor(key).use { enc ->
            header = enc.header
            assertEquals(CipherBird.SECRET_STREAM_HEADER_BYTES, header.size)
            chunks.dropLast(1).forEach { sealed += enc.push(it) }
            sealed += enc.finish(chunks.last())
        }
        sealed.zip(chunks).forEach { (s, c) -> assertEquals(c.size + CipherBird.SECRET_STREAM_CHUNK_OVERHEAD, s.size) }

        cb.secretStreamDecryptor(key, header).use { dec ->
            sealed.forEachIndexed { i, s ->
                val opened = dec.pull(s)
                assertArrayEquals(chunks[i], opened.plaintext)
                assertEquals(i == sealed.lastIndex, opened.isFinal)
            }
        }
        cb.secretStreamDecryptor(key, header).use { dec ->
            assertThrows("out of order", CipherBirdException::class.java) { dec.pull(sealed[1]) }
        }
        cb.secretStreamDecryptor(cb.randomBytes(32), header).use { dec ->
            assertThrows("wrong key", CipherBirdException::class.java) { dec.pull(sealed[0]) }
        }
    }

    @Test
    fun molecularVault() {
        val key = cb.randomBytes(32)
        val sealed = cb.molecularSealWithKey("secret".toByteArray(), key, byteArrayOf(1))
        assertArrayEquals("secret".toByteArray(), cb.molecularOpenWithKey(sealed, key, byteArrayOf(1)))
        assertThrows(CipherBirdException::class.java) { cb.molecularOpenWithKey(sealed, key, byteArrayOf(2)) }

        val ops = 2L
        val mem = 8L shl 20
        val env = cb.molecularSeal("note".toByteArray(), "correct horse", ops, mem)
        assertArrayEquals("note".toByteArray(), cb.molecularOpen(env, "correct horse"))
        assertThrows(CipherBirdException::class.java) { cb.molecularOpen(env, "wrong horse") }
    }

    @Test
    fun argon2id() {
        val phc = cb.argon2idHashStr("hunter2 \u00e9", 2, 8L shl 20)
        assertTrue(phc, phc.startsWith("\$argon2id\$v=19\$"))
        assertTrue(cb.argon2idVerifyStr("hunter2 \u00e9", phc))
        assertFalse(cb.argon2idVerifyStr("hunter2 e", phc))
        val salt = ByteArray(16) { it.toByte() }
        val k1 = cb.argon2idDerive("pw", salt, 32, 2, 8L shl 20)
        assertArrayEquals(k1, cb.argon2idDerive("pw".toByteArray(), salt, 32, 2, 8L shl 20))
        assertNotEquals(Vectors.toHex(k1), Vectors.toHex(cb.argon2idDerive("pw", salt.reversedArray(), 32, 2, 8L shl 20)))
    }

    @Test
    fun failuresCarryTheEngineStatus() {
        assertTrue("ABI major 4 engine, got ${cb.version()}", cb.version().startsWith("4."))
        val key = cb.randomBytes(32)
        val ct = cb.xchacha20Encrypt("attack at dawn".toByteArray(), key)
        ct[ct.size - 1] = (ct[ct.size - 1].toInt() xor 1).toByte()
        val tampered = assertThrows(CipherBirdException::class.java) { cb.xchacha20Decrypt(ct, key) }
        assertEquals(CipherBirdStatus.VERIFY, tampered.status)
        assertEquals("CIPHERBIRD_E_VERIFY", tampered.statusName)
        val message = tampered.message.orEmpty()
        assertTrue(message, message.isNotEmpty() && message.all { it.code in 0x20..0x7e })
        val shortKey = assertThrows(CipherBirdException::class.java) { cb.hybridKemEncapsulate(ByteArray(10)) }
        assertEquals(CipherBirdStatus.ARGUMENT, shortKey.status)
        val truncated = assertThrows(CipherBirdException::class.java) { cb.xchacha20Decrypt(ByteArray(10), key) }
        assertEquals(CipherBirdStatus.FORMAT, truncated.status)
        val ed = cb.ed25519Keygen()
        val sig = cb.ed25519Sign(byteArrayOf(1), ed.secretKey)
        sig[0] = (sig[0].toInt() xor 1).toByte()
        assertFalse(cb.ed25519Verify(byteArrayOf(1), sig, ed.publicKey))
        assertFalse(cb.ed25519Verify(byteArrayOf(1), sig, ByteArray(31)))
        val refused = assertThrows(ZstdException::class.java) { cb.zstdDecompress(byteArrayOf(1, 2, 3), 16) }
        assertEquals(CipherBirdStatus.FORMAT, refused.status)
        assertEquals(ZstdRefusal.MALFORMED, refused.refusal)
    }

    @Test
    fun manyThreadsShareTheEngine() {
        val pool = Executors.newFixedThreadPool(8)
        val kp = cb.ed25519Keygen()
        val futures = (0 until 64).map { i ->
            pool.submit<Boolean> {
                val msg = byteArrayOf(i.toByte())
                val sig = cb.ed25519Sign(msg, kp.secretKey)
                val key = cb.randomBytes(32)
                cb.ed25519Verify(msg, sig, kp.publicKey) &&
                    cb.xchacha20Decrypt(cb.xchacha20Encrypt(msg, key), key).contentEquals(msg) &&
                    cb.blake3(msg).contentEquals(cb.blake3Hasher().use { it.update(msg).finalize() })
            }
        }
        assertTrue(futures.all { it.get(60, TimeUnit.SECONDS) })
        pool.shutdown()
    }
}
