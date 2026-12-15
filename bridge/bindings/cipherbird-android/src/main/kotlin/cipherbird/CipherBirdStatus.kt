package cipherbird

/**
 * The status codes of the engine's C ABI v4: `CIPHERBIRD_OK` and the
 * `CIPHERBIRD_E_*` codes of cipherbird_c.h. A [CipherBirdException] carries
 * one in [CipherBirdException.status]. A newer engine may report a code not
 * listed here; it is still a failure.
 */
public object CipherBirdStatus {
    /** Success. */
    public const val OK: Int = 0

    /** An argument is wrong: a key or nonce of the wrong size, a value out of range, an unknown selector. */
    public const val ARGUMENT: Int = 1

    /** A check did not hold: a bad signature, MAC or tag, a wrong key or passphrase, a rejected token. */
    public const val VERIFY: Int = 2

    /** Input is malformed: bad magic or version, truncated, not canonical. */
    public const val FORMAT: Int = 3

    /** The feature is not in this engine's build profile, or the platform lacks it. */
    public const val UNAVAILABLE: Int = 4

    /** An allocation failed. */
    public const val NOMEM: Int = 5

    /** A caller-provided buffer is too small. */
    public const val BUFFER: Int = 6

    /** A handle is in the wrong state, or the engine is not initialized. */
    public const val STATE: Int = 7

    /** A file could not be read or written. */
    public const val IO: Int = 8

    /** A size, counter or capacity limit was exceeded. */
    public const val LIMIT: Int = 9

    /** The operation failed for another reason; the message says which. */
    public const val FAILED: Int = 10

    /** An unexpected internal error. */
    public const val INTERNAL: Int = 11

    private val NAMES = listOf(
        "CIPHERBIRD_OK", "CIPHERBIRD_E_ARGUMENT", "CIPHERBIRD_E_VERIFY", "CIPHERBIRD_E_FORMAT",
        "CIPHERBIRD_E_UNAVAILABLE", "CIPHERBIRD_E_NOMEM", "CIPHERBIRD_E_BUFFER", "CIPHERBIRD_E_STATE",
        "CIPHERBIRD_E_IO", "CIPHERBIRD_E_LIMIT", "CIPHERBIRD_E_FAILED", "CIPHERBIRD_E_INTERNAL",
    )

    /** The C constant's name for [status], such as "CIPHERBIRD_E_VERIFY"; "CIPHERBIRD_E_UNKNOWN" for other codes. */
    public fun name(status: Int): String = NAMES.getOrNull(status) ?: "CIPHERBIRD_E_UNKNOWN"
}
