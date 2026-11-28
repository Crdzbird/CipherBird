package cipherbird

/** Argument checks made before any native call. Each failure is an [IllegalArgumentException]. */
internal object Checks {
    const val KEY_BYTES: Int = 32
    const val STREAM_HEADER_BYTES: Int = 24
    const val ED25519_SEED_BYTES: Int = 32
    const val ED25519_SECRET_KEY_BYTES: Int = 64
    const val HMAC_MIN_KEY_BYTES: Int = 32

    fun nonNegative(n: Int, what: String) {
        require(n >= 0) { "cipherbird: $what must not be negative, got $n" }
    }

    fun positive(n: Int, what: String) {
        require(n > 0) { "cipherbird: $what must be positive, got $n" }
    }

    fun size(bytes: ByteArray, expected: Int, what: String) {
        require(bytes.size == expected) { "cipherbird: $what is $expected bytes, got ${bytes.size}" }
    }

    fun atLeast(bytes: ByteArray, minimum: Int, what: String) {
        require(bytes.size >= minimum) { "cipherbird: $what is at least $minimum bytes, got ${bytes.size}" }
    }

    fun text(bytes: ByteArray, what: String) {
        require(bytes.none { it == 0.toByte() }) { "cipherbird: $what must not contain a NUL byte" }
    }

    fun costs(ops: Long, mem: Long) {
        require(ops >= 0 && mem >= 0) { "cipherbird: Argon2id costs must not be negative" }
    }

    fun explicitCosts(ops: Long, mem: Long) {
        require(ops > 0 && mem > 0) {
            "cipherbird: Argon2id costs must be positive; 0 would select the 1 GiB SENSITIVE preset"
        }
    }

    /** The UTF-8 bytes of [value], refused when it holds U+0000, which a C string would cut short. */
    fun utf8(value: String, what: String): ByteArray {
        require(value.indexOf('\u0000') < 0) { "cipherbird: $what must not contain U+0000" }
        return value.toByteArray(Charsets.UTF_8)
    }
}
