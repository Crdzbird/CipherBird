package cipherbird

/**
 * Why [CipherBird.zstdDecompress] refused its input. [code] is the refusal's
 * code from engines before C ABI v4; [status] is the [CipherBirdStatus] a v4
 * engine reports for it. A v4 engine reports every malformed input with one
 * status, [CipherBirdStatus.FORMAT], which maps to [MALFORMED]; the message
 * of the [ZstdException] names the exact reason (no content size, trailing
 * data, a second frame).
 */
public enum class ZstdRefusal(public val code: Int, public val status: Int) {
    /** Empty, not zstd, or a frame that is truncated, corrupt or fails its checksum or declared size. */
    MALFORMED(-2, CipherBirdStatus.FORMAT),

    /** The output would exceed the maximum, by the sizes the frames declare or while decoding. */
    TOO_LARGE(-3, CipherBirdStatus.LIMIT),

    /** The content size was required and a frame does not declare it. A v4 engine reports it as [MALFORMED]. */
    NO_CONTENT_SIZE(-4, CipherBirdStatus.FORMAT),

    /** Bytes follow the last frame that do not start another frame. A v4 engine reports it as [MALFORMED]. */
    TRAILING_DATA(-5, CipherBirdStatus.FORMAT),

    /** One frame was asked for and a second frame or a skippable frame came. A v4 engine reports it as [MALFORMED]. */
    FRAME_COUNT(-6, CipherBirdStatus.FORMAT),

    /** A frame needs a dictionary; none is supported. */
    DICTIONARY(-7, CipherBirdStatus.UNAVAILABLE),
    ;

    internal companion object {
        /** The refusal a v4 engine [status] stands for, or null when it is not a refusal of the input. */
        fun of(status: Int): ZstdRefusal? = entries.firstOrNull { it.status == status }
    }
}
