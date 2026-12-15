package cipherbird

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Every vector of tests/vectors/zstd/vectors.json on the device: frames from
 * the reference zstd tool, crafted refusals including two decompression
 * bombs, and the zstd chunks of ojo's cipherpack golden files.
 */
@RunWith(AndroidJUnit4::class)
class ZstdVectorsTest {
    private val cb = CipherBird()

    @Test
    fun everyVector() {
        val doc = JSONObject(Vectors.asset("zstd/vectors.json"))
        val vectors = doc.getJSONArray("vectors")
        var passed = 0
        for (i in 0 until vectors.length()) {
            val v = vectors.getJSONObject(i)
            val flags = v.getInt("flags")
            val call = {
                cb.zstdDecompress(
                    Vectors.hex(v.getString("frame")),
                    v.getInt("max_output"),
                    oneFrame = flags and 1 != 0,
                    requireContentSize = flags and 2 != 0,
                )
            }
            var out: ByteArray? = null
            val got = try {
                out = call()
                CipherBirdStatus.OK
            } catch (e: ZstdException) {
                assertEquals(v.getString("name"), ZstdRefusal.of(e.status), e.refusal)
                e.status
            }
            assertEquals(v.getString("name"), STATUS_OF.getValue(v.getString("result")), got)
            out?.let {
                assertEquals(v.getString("name"), v.getInt("output_len"), it.size)
                assertEquals(v.getString("name"), v.getString("output_sha256"), Vectors.toHex(cb.sha256(it)))
            }
            passed++
        }
        assertTrue("expected the full vector set, ran $passed", passed >= 40)
    }

    private companion object {
        /** The ABI v4 status for each result name of the vector file, as tests/test_zstd.cpp maps them. */
        val STATUS_OF = mapOf(
            "ok" to CipherBirdStatus.OK,
            "argument" to CipherBirdStatus.ARGUMENT,
            "malformed" to CipherBirdStatus.FORMAT,
            "no_content_size" to CipherBirdStatus.FORMAT,
            "trailing_data" to CipherBirdStatus.FORMAT,
            "frame_count" to CipherBirdStatus.FORMAT,
            "too_large" to CipherBirdStatus.LIMIT,
            "dictionary" to CipherBirdStatus.UNAVAILABLE,
            "internal" to CipherBirdStatus.NOMEM,
        )
    }
}
