package cipherbird;

/**
 * The built-in signature schemes for {@link Recipe#signedBy}. For another
 * algorithm implement {@link SignatureScheme} and use
 * {@link Recipe#signedWith} and {@link Recipe#verifiedWith}.
 */
public enum SignatureAlgorithm {
    /** No signature. The AEAD still guarantees integrity, but not who sent it. */
    NONE(0),
    /** Ed25519. */
    ED25519(1),
    /** Ed25519 and ML-DSA-65 together: a forgery needs breaking both families. */
    HYBRID(2);

    private final int id;

    SignatureAlgorithm(int id) {
        this.id = id;
    }

    /**
     * The identifier recorded in the envelope header.
     *
     * @return 0, 1 or 2
     */
    public int id() {
        return id;
    }
}
