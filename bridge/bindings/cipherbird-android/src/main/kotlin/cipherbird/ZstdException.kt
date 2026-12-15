package cipherbird

/**
 * The engine refused a zstd input to [CipherBird.zstdDecompress].
 *
 * @property refusal why it was refused; the message names the exact reason
 */
public class ZstdException(public val refusal: ZstdRefusal, status: Int, message: String) :
    CipherBirdException(status, message) {
    /** A refusal with the status [refusal] maps to and a generic message. */
    public constructor(refusal: ZstdRefusal) :
        this(refusal, refusal.status, "cipherbird: zstd input refused: ${refusal.name.lowercase()}")
}
