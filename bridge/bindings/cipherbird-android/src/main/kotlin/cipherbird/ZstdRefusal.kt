package cipherbird

/**
 * Why [CipherBird.zstdDecompress] refused its input, read from the engine's
 * [status]. The message of the [ZstdException] names the exact reason, such
 * as a missing content size, trailing data or a second frame, all of which
 * are [MALFORMED].
 *
 * @property status the [CipherBirdStatus] the engine reports for this refusal
 */
public enum class ZstdRefusal(public val status: Int) {
    /** Empty, not zstd, truncated, corrupt, failing its checksum or declared size, or not the frames asked for. */
    MALFORMED(CipherBirdStatus.FORMAT),

    /** The output would exceed the maximum, by the sizes the frames declare or while decoding. */
    TOO_LARGE(CipherBirdStatus.LIMIT),

    /** A frame needs a dictionary; none is supported. */
    DICTIONARY(CipherBirdStatus.UNAVAILABLE),
    ;

    internal companion object {
        /** The refusal a [status] stands for, or null when it is not a refusal of the input. */
        fun of(status: Int): ZstdRefusal? = entries.firstOrNull { it.status == status }
    }
}
