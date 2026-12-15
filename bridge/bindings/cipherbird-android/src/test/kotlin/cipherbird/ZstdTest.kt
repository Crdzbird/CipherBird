package cipherbird

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/** The zstd call's flags, argument check and status to refusal mapping, against the fake native layer. */
class ZstdTest {
    private val native = FakeNative()
    private val cb = CipherBird(native)

    @Test
    fun flagsReachTheEngineAsItsBits() {
        val src = byteArrayOf(7)
        assertArrayEquals(byteArrayOf(1, 2, 3), cb.zstdDecompress(src, 10))
        assertEquals(listOf<Any?>(src, 10, 0), native.lastArguments)
        cb.zstdDecompress(src, 10, oneFrame = true)
        assertEquals(1, native.lastArguments[2])
        cb.zstdDecompress(src, 10, requireContentSize = true)
        assertEquals(2, native.lastArguments[2])
        cb.zstdDecompress(src, 10, oneFrame = true, requireContentSize = true)
        assertEquals(3, native.lastArguments[2])
    }

    @Test
    fun aNegativeMaximumNeverReachesNativeCode() {
        val before = native.calls.size
        assertThrows(IllegalArgumentException::class.java) { cb.zstdDecompress(byteArrayOf(), -1) }
        assertEquals(before, native.calls.size)
    }

    @Test
    fun eachRefusalStatusIsItsReason() {
        val expected = listOf(
            CipherBirdStatus.FORMAT to ZstdRefusal.MALFORMED,
            CipherBirdStatus.LIMIT to ZstdRefusal.TOO_LARGE,
            CipherBirdStatus.UNAVAILABLE to ZstdRefusal.DICTIONARY,
        )
        for ((status, refusal) in expected) {
            native.zstdStatus = status
            val thrown = assertThrows(ZstdException::class.java) { cb.zstdDecompress(byteArrayOf(1), 1) }
            assertEquals(refusal, thrown.refusal)
            assertEquals(status, thrown.status)
            assertEquals("fake zstd refusal", thrown.message)
        }
        assertEquals(listOf(ZstdRefusal.MALFORMED, ZstdRefusal.TOO_LARGE, ZstdRefusal.DICTIONARY), ZstdRefusal.entries)
    }

    @Test
    fun anyOtherStatusIsAPlainEngineFailure() {
        native.zstdStatus = CipherBirdStatus.NOMEM
        val thrown = assertThrows(CipherBirdException::class.java) { cb.zstdDecompress(byteArrayOf(1), 1) }
        assertEquals(CipherBirdException::class.java, thrown.javaClass)
        assertEquals(CipherBirdStatus.NOMEM, thrown.status)
    }
}
