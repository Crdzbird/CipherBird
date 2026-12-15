package cipherbird;

/**
 * One authenticated-encryption layer in a {@link Recipe} cascade.
 *
 * <p>The four constants are the library's layers. To add your own, implement
 * this interface with an id from 128 to 255 and {@link #register} it on both
 * the sealing and the opening side, since an envelope records only the id.
 * {@link #seal} must be authenticated encryption that binds {@code aad}, and
 * {@link #open} must throw on any change. Each layer gets a fresh key per
 * envelope. To compose several ciphers into one layer, extend
 * {@link CascadeLayer}.
 *
 * <pre>{@code
 * final class MyLayer implements ProtectionLayer {
 *     public int id() { return 200; }
 *     public String wireName() { return "my-xchacha"; }
 *     public byte[] seal(CipherBird lib, byte[] key, byte[] aad, byte[] pt) { return lib.xchacha20Encrypt(pt, key, aad); }
 *     public byte[] open(CipherBird lib, byte[] key, byte[] aad, byte[] ct) { return lib.xchacha20Decrypt(ct, key, aad); }
 * }
 * ProtectionLayer.register(new MyLayer());
 * }</pre>
 *
 * <p>Since {@link #wireName} feeds the key derivation, an implementation that
 * disagrees with the sealer fails the AEAD tag rather than yielding garbage.
 */
public interface ProtectionLayer {
    /** XChaCha20-Poly1305: a large random nonce and no timing-sensitive tables. */
    ProtectionLayer XCHACHA20_POLY1305 = new BuiltinLayer(1, "xchacha20Poly1305",
            CipherBird::xchacha20Encrypt, CipherBird::xchacha20Decrypt);

    /** AES-256-GCM: a cipher family other than ChaCha. Needs a CPU with AES instructions. */
    ProtectionLayer AES256_GCM = new BuiltinLayer(2, "aes256Gcm",
            CipherBird::aes256gcmEncrypt, CipherBird::aes256gcmDecrypt);

    /** A key-committing AEAD: binds the ciphertext to exactly one key. */
    ProtectionLayer COMMITTING = new BuiltinLayer(3, "committing",
            CipherBird::committingEncrypt, CipherBird::committingDecrypt);

    /** A whole MolecularVault (a cascade ending in a committing layer) as one layer. */
    ProtectionLayer MOLECULAR = new BuiltinLayer(4, "molecular",
            CipherBird::molecularSealWithKey, CipherBird::molecularOpenWithKey);

    /**
     * The identifier recorded in the envelope header.
     *
     * @return 1 to 4 for the built-in layers, 128 to 255 for a custom one
     */
    int id();

    /**
     * The name used in this layer's key derivation. It is part of the wire
     * format, so it must never change between the sealing and the opening side.
     *
     * @return the wire name
     */
    String wireName();

    /**
     * Authenticated encryption that binds {@code aad}.
     *
     * @param lib       the engine to call
     * @param key       a fresh 32-byte key for this layer and envelope
     * @param aad       the envelope header, which must be authenticated
     * @param plaintext the data to seal
     * @return the sealed data
     */
    byte[] seal(CipherBird lib, byte[] key, byte[] aad, byte[] plaintext);

    /**
     * The inverse of {@link #seal}; must throw on any change.
     *
     * @param lib        the engine to call
     * @param key        the layer's 32-byte key
     * @param aad        the envelope header
     * @param ciphertext the sealed data
     * @return the opened data
     */
    byte[] open(CipherBird lib, byte[] key, byte[] aad, byte[] ciphertext);

    /**
     * Makes a custom layer resolvable by id when opening envelopes. Call it on
     * both the sealing and the opening side; registering the same id under
     * another wire name is refused.
     *
     * @param layer the custom layer, with an id from 128 to 255
     * @throws IllegalArgumentException when the id is reserved
     * @throws IllegalStateException    when the id is already registered under another wire name
     */
    static void register(ProtectionLayer layer) {
        LayerRegistry.register(layer);
    }
}
