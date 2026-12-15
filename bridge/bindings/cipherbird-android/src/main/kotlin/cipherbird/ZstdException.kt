package cipherbird

/**
 * The engine refused a zstd input to [CipherBird.zstdDecompress] for [refusal].
 * [status] is the engine status the refusal came with and the message is the
 * engine's own, which names the exact reason.
 */
public class ZstdException(public val refusal: ZstdRefusal, status: Int, message: String) :
    CipherBirdException(status, message) {
    /** A refusal with the status [refusal] maps to and a generic message. */
    public constructor(refusal: ZstdRefusal) :
        this(refusal, refusal.status, "cipherbird: zstd input refused: ${refusal.name.lowercase()}")
}
