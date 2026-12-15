package cipherbird

/** The tag a SecretStream chunk carries, as libsodium's secretstream defines it. */
public enum class SecretStreamTag(public val value: Int) {
    MESSAGE(0),
    PUSH(1),
    REKEY(2),
    FINAL(3),
    ;

    internal companion object {
        fun of(value: Int): SecretStreamTag =
            entries.firstOrNull { it.value == value }
                ?: throw CipherBirdException(CipherBirdStatus.FORMAT, "cipherbird: unknown SecretStream tag $value")
    }
}
