package cipherbird

/**
 * An operation the engine refused or could not complete: a wrong key, a
 * tampered ciphertext, a malformed input. [status] is one of the
 * [CipherBirdStatus] codes, so callers can branch on the kind of failure
 * (for example [CipherBirdStatus.VERIFY] for a forged ciphertext against
 * [CipherBirdStatus.ARGUMENT] for a key the engine refused) instead of
 * parsing the message, which is the engine's own description in plain
 * ASCII. Arguments that are wrong before any native call is made raise
 * [IllegalArgumentException] instead, and a closed handle raises
 * [IllegalStateException].
 */
public open class CipherBirdException(
    /** The engine status of the failure, one of the [CipherBirdStatus] codes. */
    public val status: Int,
    message: String,
) : RuntimeException(describe(status, message)) {
    /** A failure of kind [CipherBirdStatus.FAILED] with the given message. */
    public constructor(message: String) : this(CipherBirdStatus.FAILED, message)

    /** The status as the C constant's name, such as "CIPHERBIRD_E_VERIFY". */
    public val statusName: String get() = CipherBirdStatus.name(status)
}

private fun describe(status: Int, message: String): String {
    if (message.isEmpty()) return "cipherbird: ${CipherBirdStatus.name(status)}"
    return message.map { if (it.code in 0x20..0x7e) it else '?' }.joinToString("")
}
