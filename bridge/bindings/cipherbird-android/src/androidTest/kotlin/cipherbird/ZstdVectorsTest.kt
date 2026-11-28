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
        val names = doc.getJSONObject("codes").let { codes -> codes.keys().asSequence().associateBy { codes.getInt(it) } }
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
                "ok"
            } catch (e: ZstdException) {
                names.getValue(e.refusal.code)
            }
            assertEquals(v.getString("name"), v.getString("result"), got)
            out?.let {
                assertEquals(v.getString("name"), v.getInt("output_len"), it.size)
                assertEquals(v.getString("name"), v.getString("output_sha256"), Vectors.toHex(cb.sha256(it)))
            }
            passed++
        }
        assertTrue("expected the full vector set, ran $passed", passed >= 40)
    }
}
