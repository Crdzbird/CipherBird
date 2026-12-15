package cipherbird

/**
 * One decrypted SecretStream chunk and the tag it was sealed with.
 *
 * @property plaintext the decrypted chunk
 * @property tag the tag the sender gave it
 */
public class PulledChunk(public val plaintext: ByteArray, public val tag: SecretStreamTag) {
    /** True for the chunk that ends the stream. */
    public val isFinal: Boolean get() = tag == SecretStreamTag.FINAL
}
