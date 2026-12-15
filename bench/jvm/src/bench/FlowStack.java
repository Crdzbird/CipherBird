package bench;

/**
 * What the flow-* operations need from a library, or from libraries an
 * application combines. Every call returns a fresh array, and every method may
 * be called by several threads at once.
 */
public interface FlowStack {
    /** A KEM ciphertext and the 32-byte key it carries. */
    record Encapsulated(byte[] ciphertext, byte[] key) {
    }

    /** 32 bytes from Argon2id with t=3, m=65536 KiB, p=1. */
    byte[] derive(byte[] password, byte[] salt) throws Exception;

    /** AES-256-GCM of a range of {@code data} under a random nonce: nonce, ciphertext, tag. */
    byte[] seal(byte[] key, byte[] data, int from, int length) throws Exception;

    /** The plaintext of a range of {@code data} that {@link #seal} made; throws when it was altered. */
    byte[] open(byte[] key, byte[] data, int from, int length) throws Exception;

    /** SHA-256 of a range of {@code data}. */
    byte[] sha256(byte[] data, int from, int length) throws Exception;

    /** An Ed25519 signature under the stack's key. */
    byte[] sign(byte[] msg) throws Exception;

    /** True when {@code sig} is the stack's Ed25519 signature of {@code msg}. */
    boolean verify(byte[] msg, byte[] sig) throws Exception;

    /** A fresh key for the stack's X25519 and ML-KEM-768 public key. */
    Encapsulated encaps() throws Exception;

    /** The key in {@code ciphertext}. */
    byte[] decaps(byte[] ciphertext) throws Exception;

    /** False when the library has no P-256; flow-token-es256 is then left out. */
    default boolean hasP256() {
        return true;
    }

    /** An ES256 signature, r and s of 32 bytes each, under the stack's key. */
    byte[] signP256(byte[] msg) throws Exception;

    /** True when {@code sig} is the stack's ES256 signature of {@code msg}. */
    boolean verifyP256(byte[] msg, byte[] sig) throws Exception;

    /** {@link #seal} of a whole array. */
    default byte[] seal(byte[] key, byte[] msg) throws Exception {
        return seal(key, msg, 0, msg.length);
    }

    /** {@link #open} of a whole array. */
    default byte[] open(byte[] key, byte[] sealed) throws Exception {
        return open(key, sealed, 0, sealed.length);
    }

    /** {@link #sha256} of a whole array. */
    default byte[] sha256(byte[] msg) throws Exception {
        return sha256(msg, 0, msg.length);
    }
}
