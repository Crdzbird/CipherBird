package cipherbird;

/**
 * How a {@link Recipe} signs and verifies the plaintext. The signature is made
 * before encryption, so it stays confidential.
 *
 * <p>Implement it for another algorithm with an id from 128 to 255; a custom
 * scheme is verified only through {@link Recipe#verifiedWith}. A scheme that
 * holds only a public key should throw from {@link #sign}.
 */
public interface SignatureScheme {
    /**
     * The identifier recorded in the envelope header.
     *
     * @return 1 or 2 for the built-in schemes, 128 to 255 for a custom one
     */
    int id();

    /**
     * The name {@link Recipe#describe} prints.
     *
     * @return a short readable name
     */
    String label();

    /**
     * Signs a message.
     *
     * @param lib     the engine to call
     * @param message the plaintext being sealed
     * @return the signature
     * @throws IllegalStateException when this scheme holds no secret key
     */
    byte[] sign(CipherBird lib, byte[] message);

    /**
     * Checks a signature.
     *
     * @param lib       the engine to call
     * @param message   the opened plaintext
     * @param signature the signature found in the envelope
     * @return true when the signature is valid
     */
    boolean verify(CipherBird lib, byte[] message, byte[] signature);
}
