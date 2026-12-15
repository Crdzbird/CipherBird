package cipherbird;

/**
 * The Ed25519 {@link SignatureScheme} of {@link SignatureAlgorithm#ED25519},
 * for {@link Recipe#signedWith} and {@link Recipe#verifiedWith}.
 * {@link Recipe#signedBy} and {@link Recipe#verifiedBy} build it for you.
 */
public final class Ed25519Signature implements SignatureScheme, Builtin {
    private final byte[] secretKey;
    private final byte[] publicKey;

    /**
     * A scheme that signs, verifies, or both; the keys are copied.
     *
     * @param secretKey the 64-byte secret key, or null to only verify
     * @param publicKey the 32-byte public key, or null to only sign
     */
    public Ed25519Signature(byte[] secretKey, byte[] publicKey) {
        this.secretKey = secretKey == null ? null : secretKey.clone();
        this.publicKey = publicKey == null ? null : publicKey.clone();
    }

    /**
     * A scheme that only signs.
     *
     * @param secretKey the 64-byte secret key
     * @return the scheme
     */
    public static Ed25519Signature signer(byte[] secretKey) {
        return new Ed25519Signature(secretKey, null);
    }

    /**
     * A scheme that only verifies.
     *
     * @param publicKey the 32-byte public key
     * @return the scheme
     */
    public static Ed25519Signature verifier(byte[] publicKey) {
        return new Ed25519Signature(null, publicKey);
    }

    @Override
    public int id() {
        return 1;
    }

    @Override
    public String label() {
        return "ed25519";
    }

    @Override
    public byte[] sign(CipherBird lib, byte[] message) {
        if (secretKey == null) throw new IllegalStateException("cipherbird: Ed25519Signature has no secret key");
        return lib.ed25519Sign(message, secretKey);
    }

    @Override
    public boolean verify(CipherBird lib, byte[] message, byte[] signature) {
        return publicKey != null && lib.ed25519Verify(message, signature, publicKey);
    }
}
