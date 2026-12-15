package bench;

/** The message sizes of bench/README.md, in bytes. */
public final class Sizes {
    /** sha256, and every AEAD encryption. */
    public static final int[] SMALL_TO_LARGE = {64, 1024, 1048576};

    /** sha512, blake2b-256 and blake3-256. */
    public static final int[] KIB_AND_MIB = {1024, 1048576};

    /** aes256gcm-open. */
    public static final int MIB = 1048576;

    /** The HMAC message. */
    public static final int KIB = 1024;

    /** The message every signature covers. */
    public static final int SIGNED = 64;

    /** Argon2id output length; also the secp256k1 digest length. */
    public static final int KEY = 32;

    private Sizes() {
    }
}
