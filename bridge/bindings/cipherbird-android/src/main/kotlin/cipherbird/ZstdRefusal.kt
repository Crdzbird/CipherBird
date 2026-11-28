package cipherbird

/** Why [CipherBird.zstdDecompress] refused its input: one value per engine return code. */
public enum class ZstdRefusal(public val code: Int) {
    /** Empty, not zstd, or a frame that is truncated, corrupt or fails its checksum or declared size. */
    MALFORMED(-2),

    /** The output would exceed the maximum, by the sizes the frames declare or while decoding. */
    TOO_LARGE(-3),

    /** The content size was required and a frame does not declare it. */
    NO_CONTENT_SIZE(-4),

    /** Bytes follow the last frame that do not start another frame. */
    TRAILING_DATA(-5),

    /** One frame was asked for and a second frame or a skippable frame came. */
    FRAME_COUNT(-6),

    /** A frame needs a dictionary; none is supported. */
    DICTIONARY(-7),
    ;

    internal companion object {
        fun of(code: Int): ZstdRefusal? = entries.firstOrNull { it.code == code }
    }
}
