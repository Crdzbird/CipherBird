package cipherbird

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test

/** CipherBirdException carries the engine status, its name and an ASCII message. */
class StatusErrorsTest {
    @Test
    fun theStatusAndItsNameTravelWithTheException() {
        val e = CipherBirdException(CipherBirdStatus.VERIFY, "XChaCha20-Poly1305: authentication failed")
        assertEquals(CipherBirdStatus.VERIFY, e.status)
        assertEquals("CIPHERBIRD_E_VERIFY", e.statusName)
        assertEquals("XChaCha20-Poly1305: authentication failed", e.message)
    }

    @Test
    fun aMessageIsPlainAscii() {
        val e = CipherBirdException(CipherBirdStatus.FORMAT, "bad é byte\n")
        assertEquals("bad ? byte?", e.message)
        assertFalse(e.message.orEmpty().any { it.code !in 0x20..0x7e })
    }

    @Test
    fun anEmptyMessageNamesTheStatus() {
        assertEquals("cipherbird: CIPHERBIRD_E_ARGUMENT", CipherBirdException(CipherBirdStatus.ARGUMENT, "").message)
    }

    @Test
    fun theMessageOnlyConstructorIsAGenericFailure() {
        assertEquals(CipherBirdStatus.FAILED, CipherBirdException("boom").status)
    }

    @Test
    fun statusNamesMatchTheCConstants() {
        val names = (0..11).map(CipherBirdStatus::name)
        assertEquals("CIPHERBIRD_OK", names.first())
        assertEquals("CIPHERBIRD_E_INTERNAL", names.last())
        assertEquals("CIPHERBIRD_E_NOMEM", CipherBirdStatus.name(CipherBirdStatus.NOMEM))
        assertEquals("CIPHERBIRD_E_UNKNOWN", CipherBirdStatus.name(99))
        assertEquals("CIPHERBIRD_E_UNKNOWN", CipherBirdStatus.name(-1))
        assertEquals(9, CipherBirdStatus.LIMIT)
    }

    @Test
    fun aFailedInitialisationCarriesItsStatus() {
        val failing = FakeNative().apply { initResult = CipherBirdStatus.STATE }
        val thrown = assertThrows(CipherBirdException::class.java) { CipherBird(failing) }
        assertEquals(CipherBirdStatus.STATE, thrown.status)
    }

    @Test
    fun aRefusalBuiltWithoutAnEngineMessageTakesItsStatus() {
        val e = ZstdException(ZstdRefusal.TOO_LARGE)
        assertEquals(CipherBirdStatus.LIMIT, e.status)
        assertEquals(ZstdRefusal.TOO_LARGE, e.refusal)
    }

    @Test
    fun aRefusedHasherUpdateIsAStateError() {
        val native = FakeNative().apply { hasherUpdateResult = false }
        CipherBird(native).blake3Hasher().use { hasher ->
            val thrown = assertThrows(CipherBirdException::class.java) { hasher.update(byteArrayOf(1)) }
            assertEquals(CipherBirdStatus.STATE, thrown.status)
        }
    }
}
