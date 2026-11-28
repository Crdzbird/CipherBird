package cipherbird

/** One decrypted SecretStream chunk and the tag it was sealed with. */
public class PulledChunk(public val plaintext: ByteArray, public val tag: SecretStreamTag) {
    /** True for the chunk that ends the stream. */
    public val isFinal: Boolean get() = tag == SecretStreamTag.FINAL
}
