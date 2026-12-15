package cipherbird;

/**
 * The algorithm families an engine can be built with. Each bit is the
 * matching CIPHERBIRD_FEATURE_* value of cipherbird_c.h; {@link CipherBird#features()}
 * reports which ones the loaded engine has.
 */
public enum EngineFeature {
    /** libsodium families: hashes, AEADs, X25519, Ed25519, vault, keyring. */
    CLASSIC(1),
    /** BLAKE3. */
    BLAKE3(1 << 1),
    /** ML-KEM, ML-DSA and SLH-DSA. */
    POST_QUANTUM(1 << 2),
    /** AES-256-GCM-SIV, SHA-3, HPKE AES-GCM and the families built on them. */
    OPENSSL(1 << 3),
    /** The hybrid KEM and signature combiners. */
    HYBRID(1 << 4),
    /** BLS12-381 and BBS. */
    BLS(1 << 5),
    /** secp256k1 and the EVM helpers. */
    SECP256K1(1 << 6),
    /** P-256 ECDSA (ES256). */
    P256(1 << 7),
    /** Steganography and the media seals. */
    STEGO(1 << 8),
    /** Media entropy and the live entropy source. */
    MEDIA_ENTROPY(1 << 9),
    /** The OpenSSL FIPS provider functions. */
    FIPS(1 << 10),
    /** A test build with deterministic-nonce entry points; never ship it. */
    TEST_HOOKS(1 << 31);

    private final int bit;

    EngineFeature(int bit) {
        this.bit = bit;
    }

    /**
     * The flag's bit in {@code cipherbird_features()}.
     *
     * @return the CIPHERBIRD_FEATURE_* bit
     */
    public int bit() {
        return bit;
    }
}
