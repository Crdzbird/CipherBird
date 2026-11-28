package cipherbird

import androidx.test.platform.app.InstrumentationRegistry

/**
 * Reads the repository's own test vectors, packaged as test assets straight
 * from `tests/vectors` and from the pinned BLAKE3 source tarball, so the
 * device runs exactly the vectors the C++ suite runs.
 */
internal object Vectors {
    class KemDecap(val tc: Int, val dk: ByteArray, val c: ByteArray, val k: ByteArray)

    class SigVer(
        val tc: Int,
        val expectValid: Boolean,
        val pk: ByteArray,
        val msg: ByteArray,
        val ctx: ByteArray,
        val sig: ByteArray,
    )

    fun asset(name: String): String =
        InstrumentationRegistry.getInstrumentation().context.assets.open(name).use {
            it.readBytes().toString(Charsets.UTF_8)
        }

    fun hex(s: String): ByteArray {
        require(s.length % 2 == 0) { "odd hex length" }
        return ByteArray(s.length / 2) { i -> s.substring(2 * i, 2 * i + 2).toInt(16).toByte() }
    }

    fun toHex(b: ByteArray): String = b.joinToString("") { "%02x".format(it.toInt() and 0xff) }

    /** The entries of one `inline constexpr ... name[] = { ... };` array in pqc_kat_vectors.hpp. */
    private fun entries(header: String, name: String): List<String> {
        val start = header.indexOf(" $name[] = {")
        require(start >= 0) { "no $name in pqc_kat_vectors.hpp" }
        val end = header.indexOf("\n};", start)
        return header.substring(header.indexOf('{', start) + 1, end)
            .split(Regex("""\n\s*\{""")).map { it.trim() }.filter { it.isNotEmpty() }
    }

    private fun strings(entry: String): List<String> = Regex("\"([0-9A-Fa-f]*)\"").findAll(entry).map { it.groupValues[1] }.toList()

    private fun leadingFields(entry: String): List<String> = entry.removePrefix("{").substringBefore('"').split(',').map { it.trim() }

    fun mlKem768Decap(): List<KemDecap> {
        val header = asset("pqc_kat_vectors.hpp")
        return entries(header, "ml_kem_768_decap").map { e ->
            val s = strings(e)
            KemDecap(leadingFields(e)[0].toInt(), hex(s[0]), hex(s[1]), hex(s[2]))
        }
    }

    fun mlDsa65SigVer(): List<SigVer> {
        val header = asset("pqc_kat_vectors.hpp")
        return entries(header, "ml_dsa_65_sigver").map { e ->
            val f = leadingFields(e)
            val s = strings(e)
            SigVer(f[0].toInt(), f[1] == "true", hex(s[0]), hex(s[1]), hex(s[2]), hex(s[3]))
        }
    }

    /** BLAKE3's input pattern: bytes 0, 1, ..., 250 repeating. */
    fun blake3Input(length: Int): ByteArray = ByteArray(length) { i -> (i % 251).toByte() }
}
