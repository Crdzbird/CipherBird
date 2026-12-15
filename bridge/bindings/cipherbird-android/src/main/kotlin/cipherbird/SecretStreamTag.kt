package cipherbird

/**
 * The tag a SecretStream chunk carries, as libsodium's secretstream defines it.
 *
 * @property value the tag byte on the wire
 */
public enum class SecretStreamTag(public val value: Int) {
    /** An ordinary chunk; the default. */
    MESSAGE(0),

    /** The end of a logical message inside the stream; the stream goes on. */
    PUSH(1),

    /** Derives a new key after this chunk, so earlier chunks cannot be decrypted with a later key. */
    REKEY(2),

    /** The last chunk; a stream without one was truncated. */
    FINAL(3),
    ;

    internal companion object {
        fun of(value: Int): SecretStreamTag =
            entries.firstOrNull { it.value == value }
                ?: throw CipherBirdException(CipherBirdStatus.FORMAT, "cipherbird: unknown SecretStream tag $value")
    }
}
