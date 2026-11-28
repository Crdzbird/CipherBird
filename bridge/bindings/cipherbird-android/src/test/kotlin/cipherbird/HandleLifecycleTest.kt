package cipherbird

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** Native handles are freed exactly once and refuse every use after close. */
class HandleLifecycleTest {
    private val native = FakeNative()
    private val cb = CipherBird(native)
    private val key = ByteArray(32)

    @Test
    fun hasherIsFreedOnceAndRefusesUseAfterClose() {
        val hasher = cb.blake3Hasher()
        hasher.update(byteArrayOf(1)).update(byteArrayOf(2))
        hasher.close()
        hasher.close()
        assertEquals(listOf(11L), native.freed)
        assertThrows(IllegalStateException::class.java) { hasher.update(byteArrayOf(3)) }
        assertThrows(IllegalStateException::class.java) { hasher.finalize() }
    }

    @Test
    fun aRefusedUpdateIsAnException() {
        native.hasherUpdateResult = false
        cb.blake3Hasher().use { hasher ->
            assertThrows(CipherBirdException::class.java) { hasher.update(byteArrayOf(1)) }
        }
    }

    @Test
    fun finalizeChecksItsLength() {
        cb.blake3Hasher().use { hasher ->
            assertThrows(IllegalArgumentException::class.java) { hasher.finalize(0) }
        }
    }

    @Test
    fun encryptorReadsItsHeaderAndTagsTheLastChunkFinal() {
        cb.secretStreamEncryptor(key).use { enc ->
            assertEquals(24, enc.header.size)
            enc.push(byteArrayOf(1))
            assertEquals(SecretStreamTag.MESSAGE.value, native.lastArguments[2])
            enc.finish(byteArrayOf(2))
            assertEquals(SecretStreamTag.FINAL.value, native.lastArguments[2])
        }
        assertEquals(listOf(21L), native.freed)
    }

    @Test
    fun anEncryptorWhoseHeaderFailsIsFreed() {
        native.failHeader = true
        assertThrows(CipherBirdException::class.java) { cb.secretStreamEncryptor(key) }
        assertEquals(listOf(21L), native.freed)
    }

    @Test
    fun decryptorReportsTheTagOfEachChunk() {
        cb.secretStreamDecryptor(key, ByteArray(24)).use { dec ->
            native.pulledTag = 0
            val first = dec.pull(byteArrayOf(1))
            assertEquals(SecretStreamTag.MESSAGE, first.tag)
            native.pulledTag = 3
            assertTrue(dec.pull(byteArrayOf(2)).isFinal)
            native.pulledTag = 9
            assertThrows(CipherBirdException::class.java) { dec.pull(byteArrayOf(3)) }
        }
        assertEquals(listOf(31L), native.freed)
    }

    @Test
    fun aHandleDroppedWithoutCloseIsFreedOnce() {
        dropWithoutClose()
        val deadline = System.nanoTime() + 10_000_000_000L
        while (native.freed.isEmpty() && System.nanoTime() < deadline) {
            System.gc()
            Thread.sleep(20)
        }
        assertEquals(listOf(21L), native.freed)
    }

    private fun dropWithoutClose() {
        cb.secretStreamEncryptor(key).push(byteArrayOf(1))
    }

    @Test
    fun aClosedDecryptorRefusesToPull() {
        val dec = cb.secretStreamDecryptor(key, ByteArray(24))
        dec.close()
        assertThrows(IllegalStateException::class.java) { dec.pull(byteArrayOf(1)) }
    }
}
