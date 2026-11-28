package cipherbird

import java.io.Closeable

/**
 * The receiving end of a SecretStream. Each [pull] opens the next chunk in
 * order and fails with [CipherBirdException] on a forged, reordered or
 * truncated chunk. Always [close] it.
 */
public class SecretStreamDecryptor internal constructor(private val native: NativeApi, handle: Long) : Closeable {
    private val handle = NativeHandle(handle, "SecretStream decryptor", native::streamDecFree).also { HandleReaper.watch(this, it) }

    /** Opens the next chunk. */
    public fun pull(chunk: ByteArray): PulledChunk =
        handle.withHandle { h ->
            val tag = IntArray(1)
            val plaintext = native.streamDecPull(h, chunk, tag)
            PulledChunk(plaintext, SecretStreamTag.of(tag[0]))
        }

    /** Frees the native state, which holds the stream key. Safe to call more than once. */
    override fun close() {
        handle.close()
    }
}
