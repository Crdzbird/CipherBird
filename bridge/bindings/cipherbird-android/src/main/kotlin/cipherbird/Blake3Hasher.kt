package cipherbird

import java.io.Closeable

/**
 * Incremental BLAKE3 over data that arrives in pieces, plain or keyed. Feed it
 * with [update], read the digest once with [finalize], and always [close] it
 * (or use it inside `use {}`) to free the native state.
 */
public class Blake3Hasher internal constructor(private val native: NativeApi, handle: Long) : Closeable {
    private val handle = NativeHandle(handle, "BLAKE3 hasher", native::blake3HasherFree).also { HandleReaper.watch(this, it) }

    /** Adds [data] to the digest. Fails after [finalize]. */
    public fun update(data: ByteArray): Blake3Hasher {
        handle.withHandle { h ->
            if (!native.blake3HasherUpdate(h, data)) {
                throw CipherBirdException(CipherBirdStatus.STATE, "cipherbird: BLAKE3 hasher is already finalized")
            }
        }
        return this
    }

    /** The digest of everything added, [outLen] bytes (32 by default). Callable once. */
    public fun finalize(outLen: Int = CipherBird.HASH_BYTES): ByteArray {
        Checks.positive(outLen, "BLAKE3 output length")
        return handle.withHandle { h -> native.blake3HasherFinalize(h, outLen) }
    }

    /** Frees the native state. Safe to call more than once. */
    override fun close() {
        handle.close()
    }
}
