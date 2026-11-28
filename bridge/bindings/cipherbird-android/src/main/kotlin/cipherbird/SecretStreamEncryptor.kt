package cipherbird

import java.io.Closeable

/**
 * The sending end of a SecretStream (XChaCha20-Poly1305 chunked AEAD). Send
 * [header] first, then every [push] and the one [finish]. Always [close] it.
 */
public class SecretStreamEncryptor internal constructor(private val native: NativeApi, handle: Long) : Closeable {
    private val handle = NativeHandle(handle, "SecretStream encryptor", native::streamEncFree).also { HandleReaper.watch(this, it) }

    /** The 24 byte header the decryptor needs. */
    public val header: ByteArray =
        try {
            this.handle.withHandle { h -> native.streamEncHeader(h) }
        } catch (e: RuntimeException) {
            this.handle.close()
            throw e
        }

    /** Seals one chunk tagged [tag], [SecretStreamTag.MESSAGE] by default. */
    public fun push(chunk: ByteArray, tag: SecretStreamTag = SecretStreamTag.MESSAGE): ByteArray =
        handle.withHandle { h -> native.streamEncPush(h, chunk, tag.value) }

    /** Seals the last chunk, tagged [SecretStreamTag.FINAL]. */
    public fun finish(chunk: ByteArray): ByteArray = push(chunk, SecretStreamTag.FINAL)

    /** Frees the native state, which holds the stream key. Safe to call more than once. */
    override fun close() {
        handle.close()
    }
}
