package cipherbird

/**
 * An operation the engine refused or could not complete: a wrong key, a
 * tampered ciphertext, a malformed input. The message is the engine's own
 * error text. Arguments that are wrong before any native call is made raise
 * [IllegalArgumentException] instead, and a closed handle raises
 * [IllegalStateException].
 */
public open class CipherBirdException(message: String) : RuntimeException(message)
