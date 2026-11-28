package cipherbird

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Known-answer tests on the device, through the JNI binding into the shipped
 * engine. Sources: tests/test_kat.cpp and tests/test_hash.cpp (RFC 8032,
 * SHA-256), tests/vectors/pqc_kat_vectors.hpp (NIST ACVP ML-KEM-768 and
 * ML-DSA-65, the post-quantum halves of the hybrid KEM and hybrid signature),
 * the official BLAKE3 test_vectors.json from the pinned BLAKE3 tarball, and
 * RFC 4231 for HMAC-SHA256.
 */
@RunWith(AndroidJUnit4::class)
class KnownAnswerTest {
    private val cb = CipherBird()
    private val hex = Vectors::hex

    @Test
    fun sha256() {
        assertEquals(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            Vectors.toHex(cb.sha256("abc".toByteArray())),
        )
        assertEquals(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            Vectors.toHex(cb.sha256(ByteArray(0))),
        )
    }

    @Test
    fun hmacSha256Rfc4231Case6() {
        val key = ByteArray(131) { 0xaa.toByte() }
        val msg = "Test Using Larger Than Block-Size Key - Hash Key First".toByteArray()
        val mac = cb.hmacSha256(msg, key)
        assertEquals("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54", Vectors.toHex(mac))
        assertTrue(cb.hmacSha256Verify(msg, mac, key))
        mac[0] = (mac[0].toInt() xor 1).toByte()
        assertFalse(cb.hmacSha256Verify(msg, mac, key))
    }

    @Test
    fun ed25519Rfc8032Test1() {
        val kp = cb.ed25519KeygenFromSeed(hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"))
        assertEquals("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", Vectors.toHex(kp.publicKey))
        val sig = cb.ed25519Sign(ByteArray(0), kp.secretKey)
        assertEquals(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e0652249015" +
                "55fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            Vectors.toHex(sig),
        )
        assertTrue(cb.ed25519Verify(ByteArray(0), sig, kp.publicKey))
        assertFalse(cb.ed25519Verify(byteArrayOf(0), sig, kp.publicKey))
    }

    @Test
    fun blake3OfficialVectors() {
        val doc = JSONObject(Vectors.asset("blake3/test_vectors.json"))
        val key = doc.getString("key").toByteArray(Charsets.US_ASCII)
        val context = doc.getString("context_string")
        val cases = doc.getJSONArray("cases")
        assertTrue(cases.length() >= 30)
        for (i in 0 until cases.length()) {
            val case = cases.getJSONObject(i)
            val input = Vectors.blake3Input(case.getInt("input_len"))
            val hash = hex(case.getString("hash"))
            val keyed = hex(case.getString("keyed_hash"))
            val derived = hex(case.getString("derive_key"))
            val label = "input_len=${input.size}"
            assertArrayEquals(label, hash, cb.blake3(input, hash.size))
            assertArrayEquals(label, hash.copyOf(32), cb.blake3(input))
            assertArrayEquals(label, keyed, cb.blake3Keyed(input, key, keyed.size))
            assertArrayEquals(label, derived, cb.blake3DeriveKey(context, input, derived.size))
            assertArrayEquals(label, hash, incremental(input, null, hash.size))
            assertArrayEquals(label, keyed, incremental(input, key, keyed.size))
        }
    }

    private fun incremental(input: ByteArray, key: ByteArray?, outLen: Int): ByteArray =
        cb.blake3Hasher(key).use { hasher ->
            var offset = 0
            var step = 1
            while (offset < input.size) {
                val end = minOf(input.size, offset + step)
                hasher.update(input.copyOfRange(offset, end))
                offset = end
                step = step * 3 + 1
            }
            hasher.finalize(outLen)
        }

    @Test
    fun mlKem768DecapsulationAcvp() {
        val vectors = Vectors.mlKem768Decap()
        assertEquals(3, vectors.size)
        for (v in vectors) {
            assertArrayEquals("tc=${v.tc}", v.k, cb.mlKemDecapsulate(v.c, v.dk, MlKemLevel.ML_KEM_768))
        }
    }

    /**
     * The C ABI verifies with an empty context, so only the ACVP vectors with
     * an empty context apply; each must give its expected verdict, and a copy
     * with one bit flipped in the signature or the message must be refused.
     */
    @Test
    fun mlDsa65SignatureVerificationAcvp() {
        val vectors = Vectors.mlDsa65SigVer().filter { it.ctx.isEmpty() }
        assertTrue("no ML-DSA-65 vector with an empty context", vectors.isNotEmpty())
        for (v in vectors) {
            assertEquals("tc=${v.tc}", v.expectValid, cb.mlDsaVerify(v.msg, v.sig, v.pk, MlDsaLevel.ML_DSA_65))
            val sig = v.sig.copyOf().also { it[it.size / 2] = (it[it.size / 2].toInt() xor 1).toByte() }
            assertFalse("tc=${v.tc} tampered signature", cb.mlDsaVerify(v.msg, sig, v.pk, MlDsaLevel.ML_DSA_65))
            if (v.msg.isNotEmpty()) {
                val msg = v.msg.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
                assertFalse("tc=${v.tc} tampered message", cb.mlDsaVerify(msg, v.sig, v.pk, MlDsaLevel.ML_DSA_65))
            }
        }
    }
}
