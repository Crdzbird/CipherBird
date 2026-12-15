package cipherbird

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import quickStart

/** Runs examples/QuickStart.kt, the README's quick start, on the device. */
@RunWith(AndroidJUnit4::class)
class QuickStartTest {
    @Test
    fun quickStartHashesEncryptsAndSigns() {
        assertEquals(
            listOf(
                "sha256: d502810c71aeb17e5ea1cbf930b46b87bb645a75df45f500230d061992aeb90a",
                "decrypted: attack at dawn",
                "verified: true",
            ),
            quickStart(),
        )
    }
}
