package cipherbird;

/**
 * Where a {@link Recipe}'s 32-byte root key comes from.
 *
 * <p>Implement it for a hardware token, a KMS or a keyring: anything that can
 * produce the same 32 bytes again when opening. The recipe refuses any other
 * length. Ids 0 to 127 are reserved; a custom source uses 128 to 255.
 */
public interface KeySource {
    /**
     * The identifier recorded in the envelope header.
     *
     * @return 0 to 2 for the built-in sources, 128 to 255 for a custom one
     */
    int id();

    /**
     * The name {@link Recipe#describe} prints.
     *
     * @return a short readable name
     */
    String label();

    /**
     * Produces the root key.
     *
     * @param lib          the engine to call
     * @param salt         16 random bytes, fresh for each envelope and stored in it
     * @param argon2Ops    the recipe's Argon2id passes, for sources that stretch a weak input
     * @param argon2Memory the recipe's Argon2id memory in bytes
     * @return the 32-byte root key
     */
    byte[] deriveRoot(CipherBird lib, byte[] salt, long argon2Ops, long argon2Memory);
}
