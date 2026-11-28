package cipherbird

/** The engine refused a zstd input to [CipherBird.zstdDecompress] for [refusal]. */
public class ZstdException(public val refusal: ZstdRefusal) :
    CipherBirdException("cipherbird: zstd input refused: ${refusal.name.lowercase()}")
