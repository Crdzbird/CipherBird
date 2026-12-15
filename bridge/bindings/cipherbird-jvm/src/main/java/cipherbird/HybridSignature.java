package cipherbird;

/**
 * The Ed25519 and ML-DSA-65 {@link SignatureScheme} of {@link SignatureAlgorithm#HYBRID},
 * for {@link Recipe#signedWith} and {@link Recipe#verifiedWith}.
 * {@link Recipe#signedBy} and {@link Recipe#verifiedBy} build it for you.
 */
public final class HybridSignature implements SignatureScheme, Builtin {
    private final byte[] secretKey;
    private final byte[] publicKey;

    /**
     * A scheme that signs, verifies, or both; the keys are copied.
     *
     * @param secretKey the hybrid secret key from {@link CipherBird#hybridSigKeygen()}, or null to only verify
     * @param publicKey the hybrid public key, or null to only sign
     */
    public HybridSignature(byte[] secretKey, byte[] publicKey) {
        this.secretKey = secretKey == null ? null : secretKey.clone();
        this.publicKey = publicKey == null ? null : publicKey.clone();
    }

    /**
     * A scheme that only signs.
     *
     * @param secretKey the hybrid secret key from {@link CipherBird#hybridSigKeygen()}
     * @return the scheme
     */
    public static HybridSignature signer(byte[] secretKey) {
        return new HybridSignature(secretKey, null);
    }

    /**
     * A scheme that only verifies.
     *
     * @param publicKey the hybrid public key
     * @return the scheme
     */
    public static HybridSignature verifier(byte[] publicKey) {
        return new HybridSignature(null, publicKey);
    }

    @Override
    public int id() {
        return 2;
    }

    @Override
    public String label() {
        return "hybrid";
    }

    @Override
    public byte[] sign(CipherBird lib, byte[] message) {
        if (secretKey == null) throw new IllegalStateException("cipherbird: HybridSignature has no secret key");
        return lib.hybridSigSign(message, secretKey);
    }

    @Override
    public boolean verify(CipherBird lib, byte[] message, byte[] signature) {
        return publicKey != null && lib.hybridSigVerify(message, signature, publicKey);
    }
}
