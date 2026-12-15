package cipherbird

import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Each snippet of README.md, verbatim between the setup and the assertions, on the device. */
@RunWith(AndroidJUnit4::class)
class ReadmeSnippetsTest {
    private val cb = CipherBird()
    private val plaintext = "the plaintext".toByteArray()
    private val document = "the document".toByteArray()

    @Test
    fun hashMacAndKeyDerivation() {
        val data = "hello".toByteArray()
        val sha256 = cb.sha256(data)
        val sha512 = cb.sha512(data)
        val blake3 = cb.blake3(data)

        val macKey = cb.randomBytes(32)
        val mac = cb.hmacSha256(data, macKey)
        val authentic = cb.hmacSha256Verify(data, mac, macKey)

        val subKey = cb.blake3DeriveKey("my-app 2026 file key", macKey)
        val hkdfKey = cb.hkdfDerive(macKey, info = "my-app sync".toByteArray())

        assertEquals(listOf(32, 64, 32, 32, 32), listOf(sha256.size, sha512.size, blake3.size, subKey.size, hkdfKey.size))
        assertTrue(authentic)
    }

    @Test
    fun aead() {
        val key = cb.randomBytes(32)
        val header = "invoice 42".toByteArray()
        val sealed = cb.xchacha20Encrypt(plaintext, key, aad = header)
        val opened = cb.xchacha20Decrypt(sealed, key, aad = header)

        assertArrayEquals(plaintext, opened)
    }

    @Test
    fun stream() {
        val received = mutableListOf<String>()
        val streamKey = cb.randomBytes(32)
        val chunks = mutableListOf<ByteArray>()
        val header = cb.secretStreamEncryptor(streamKey).use { enc ->
            chunks += enc.push("part one".toByteArray())
            chunks += enc.finish("part two".toByteArray())
            enc.header
        }
        cb.secretStreamDecryptor(streamKey, header).use { dec ->
            for (chunk in chunks) {
                val pulled = dec.pull(chunk)
                received += String(pulled.plaintext)
                if (pulled.isFinal) break
            }
        }

        assertEquals(listOf("part one", "part two"), received)
    }

    @Test
    fun signAndVerify() {
        val signature = cb.ed25519Keygen().use { signer ->
            val sig = cb.ed25519Sign(document, signer.secretKey)
            check(cb.ed25519Verify(document, sig, signer.publicKey))
            sig
        }

        assertEquals(64, signature.size)
    }

    @Test
    fun passwords() {
        val stored = cb.argon2idHashStr("correct horse battery staple", ops = 2, mem = 64L shl 20)
        val ok = cb.argon2idVerifyStr("correct horse battery staple", stored)

        val salt = cb.randomBytes(16)
        val fileKey = cb.argon2idDerive("correct horse battery staple", salt, keyLen = 32, ops = 3, mem = 64L shl 20)

        assertTrue(ok)
        assertEquals(32, fileKey.size)
    }

    @Test
    fun keyExchange() {
        val sessionKey = cb.x25519Keygen().use { alice ->
            cb.x25519Keygen().use { bob ->
                val shared = cb.x25519SharedSecret(alice.secretKey, bob.publicKey)
                cb.hkdfDerive(shared, info = "chat v1".toByteArray())
            }
        }

        assertEquals(32, sessionKey.size)
    }

    @Test
    fun postQuantumAndHybrid() {
        cb.hybridKemKeygen().use { recipient ->
            cb.hybridKemEncapsulate(recipient.publicKey).use { sent ->
                val received = cb.hybridKemDecapsulate(sent.ciphertext, recipient.secretKey)
                check(received.contentEquals(sent.sharedSecret))
            }
        }

        cb.hybridSigKeygen().use { signer ->
            val sig = cb.hybridSigSign(document, signer.secretKey)
            check(cb.hybridSigVerify(document, sig, signer.publicKey))
        }
    }

    @Test
    fun zstd() {
        val compressed = Vectors.hex("28b52ffd2001090000" + "61")
        val text = cb.zstdDecompress(compressed, maxOutput = 1 shl 20)

        assertArrayEquals("a".toByteArray(), text)
    }

    @Test
    fun errors() {
        val key = cb.randomBytes(32)
        val tampered = cb.xchacha20Encrypt(plaintext, key)
        tampered[0] = (tampered[0].toInt() xor 1).toByte()
        var seen = CipherBirdStatus.OK
        try {
            cb.xchacha20Decrypt(tampered, key)
        } catch (e: CipherBirdException) {
            if (e.status == CipherBirdStatus.VERIFY) Log.w("app", "rejected: ${e.statusName}")
            seen = e.status
        }

        assertEquals(CipherBirdStatus.VERIFY, seen)
    }
}
