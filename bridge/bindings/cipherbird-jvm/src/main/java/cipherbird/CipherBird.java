package cipherbird;

import java.lang.foreign.MemorySegment;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.Set;

/**
 * The CipherBird engine for Java and Kotlin, called through the Foreign
 * Function and Memory API (Java 22 or later).
 *
 * <p>Creating an instance loads the engine and initialises it. The engine is
 * found at the path in the {@code cipherbird.path} system property or the
 * {@code CIPHERBIRD_LIBRARY} environment variable when either is set, and
 * otherwise is the one packed in this jar for the running platform. Close the
 * instance when done; an instance is safe to share between threads until then.
 *
 * <pre>{@code
 * try (CipherBird cb = new CipherBird()) {
 *     byte[] key = cb.randomBytes(32);
 *     byte[] box = cb.xchacha20Encrypt("hello".getBytes(UTF_8), key);
 *     byte[] back = cb.xchacha20Decrypt(box, key);
 * }
 * }</pre>
 *
 * <p><b>Errors.</b> A failed engine call throws {@link CipherBirdException},
 * whose {@link CipherBirdException#status()} is one of the
 * {@link CipherBirdStatus} codes of the C ABI v4 and whose message is the
 * engine's description. The {@code *Verify} methods and
 * {@link #secureEqual} return {@code false} when the check does not hold or an
 * argument is malformed, and throw only when the check could not be made. A
 * {@code null} argument throws {@link NullPointerException}.
 *
 * <p><b>Secrets.</b> Every input is copied into native memory for the call and
 * that copy is overwritten with zeros afterwards; every engine result is
 * copied into a Java array and the engine's copy is wiped and freed. The
 * returned arrays live on the Java heap: overwrite keys, shared secrets and
 * plaintexts with {@code Arrays.fill(bytes, (byte) 0)} when done, or close the
 * {@link KeyPair} or {@link Encaps} that holds them.
 */
public final class CipherBird implements AutoCloseable {
    private static final byte[] EMPTY = new byte[0];
    private static final int DIGEST_BYTES = 32;
    private static final String KEYPAIR_FREE = "cipherbird_keypair_free";
    private static final String ENCAPS_FREE = "cipherbird_kem_encaps_free";

    private final Engine engine;

    /**
     * A public key and its secret key, as raw bytes. Closing it overwrites the
     * secret key with zeros.
     *
     * @param publicKey the public key, safe to share
     * @param secretKey the secret key; keep it private and close the pair when done
     */
    public record KeyPair(byte[] publicKey, byte[] secretKey) implements AutoCloseable {
        /** Overwrites {@link #secretKey()} with zeros. */
        @Override
        public void close() {
            Arrays.fill(secretKey, (byte) 0);
        }
    }

    /**
     * The result of a KEM encapsulation. Closing it overwrites the shared
     * secret with zeros.
     *
     * @param ciphertext   the ciphertext to send to the owner of the public key
     * @param sharedSecret the 32-byte shared secret, which the receiver recovers by decapsulating
     */
    public record Encaps(byte[] ciphertext, byte[] sharedSecret) implements AutoCloseable {
        /** Overwrites {@link #sharedSecret()} with zeros. */
        @Override
        public void close() {
            Arrays.fill(sharedSecret, (byte) 0);
        }
    }

    /**
     * Loads the engine and initialises it.
     *
     * @throws IllegalStateException when no engine can be found or loaded
     * @throws CipherBirdException   when the engine cannot start
     */
    public CipherBird() {
        engine = new Engine(NativeLoader.path());
        try {
            init();
        } catch (RuntimeException e) {
            engine.close();
            throw e;
        }
    }

    /**
     * Initialises the engine. The constructor calls it; calling it again is harmless.
     *
     * @throws CipherBirdException when the engine cannot start
     */
    public void init() {
        engine.run("cipherbird_init");
    }

    /**
     * The engine's version, such as "4.0.0".
     *
     * @return the version string
     */
    public String version() {
        return engine.string("cipherbird_version");
    }

    /**
     * The engine's C ABI version, {@code (major << 16) | minor}.
     *
     * @return the ABI version as an unsigned value; {@code 0x40000} for ABI v4.0
     */
    public long abiVersion() {
        return Integer.toUnsignedLong(engine.intValue("cipherbird_abi_version"));
    }

    /**
     * The algorithm families the loaded engine was built with.
     *
     * @return the families present
     */
    public Set<EngineFeature> features() {
        int bits = engine.intValue("cipherbird_features");
        Set<EngineFeature> out = EnumSet.noneOf(EngineFeature.class);
        for (EngineFeature f : EngineFeature.values()) {
            if ((bits & f.bit()) != 0) out.add(f);
        }
        return out;
    }

    /**
     * Whether the loaded engine was built with a family.
     *
     * @param feature the family to ask about
     * @return true when the engine has it
     */
    public boolean has(EngineFeature feature) {
        return features().contains(feature);
    }

    /**
     * Bytes from the operating system's secure random source.
     *
     * @param n how many bytes, 0 or more
     * @return {@code n} random bytes
     * @throws CipherBirdException ARGUMENT for a negative count
     */
    public byte[] randomBytes(int n) {
        if (n < 0) throw new CipherBirdException(CipherBirdStatus.ARGUMENT, "cipherbird: random length is negative");
        return engine.bytes("cipherbird_random_bytes", (long) n);
    }

    /**
     * Whether this platform can measure physical noise for
     * {@link #trueRandomBytes(int)}.
     *
     * @return true when true random bytes can be generated here
     */
    public boolean trueRandomAvailable() {
        return engine.intValue("cipherbird_true_random_available") == 1;
    }

    /**
     * Generates bytes from physical noise measured during the call:
     * processor timing, health-tested, extracted and mixed with the system
     * generator, so the result is never weaker than {@link #randomBytes(int)}.
     * It takes about 2 ms plus 1 ms per 32 bytes and keeps a second core busy
     * meanwhile: use it for keys and seeds.
     *
     * @param n how many bytes, 1 to 65536
     * @return n bytes
     * @throws CipherBirdException ARGUMENT for a count out of range,
     *         UNAVAILABLE where the platform cannot measure noise, FAILED
     *         when the noise does not pass its tests
     */
    public byte[] trueRandomBytes(int n) {
        if (n < 1) throw new CipherBirdException(CipherBirdStatus.ARGUMENT, "cipherbird: true random length must be at least 1");
        return engine.bytes("cipherbird_true_random_bytes", (long) n);
    }

    /**
     * Compares two arrays in constant time.
     *
     * @param a one array
     * @param b the other array
     * @return true when they have the same length and contents
     */
    public boolean secureEqual(byte[] a, byte[] b) {
        return engine.holds("cipherbird_secure_equal", a, b);
    }

    /**
     * SHA-256.
     *
     * @param msg the message
     * @return the 32-byte digest
     */
    public byte[] sha256(byte[] msg) {
        return engine.bytes("cipherbird_sha256", msg);
    }

    /**
     * SHA-512.
     *
     * @param msg the message
     * @return the 64-byte digest
     */
    public byte[] sha512(byte[] msg) {
        return engine.bytes("cipherbird_sha512", msg);
    }

    /**
     * BLAKE2b-512.
     *
     * @param msg the message
     * @return the 64-byte digest
     */
    public byte[] blake2b(byte[] msg) {
        return blake2b(msg, EMPTY);
    }

    /**
     * Keyed BLAKE2b-512, a MAC.
     *
     * @param msg the message
     * @param key the key, 16 to 64 bytes, or empty for a plain digest
     * @return the 64-byte digest
     * @throws CipherBirdException ARGUMENT for a key of another length
     */
    public byte[] blake2b(byte[] msg, byte[] key) {
        return engine.bytes("cipherbird_blake2b", msg, key);
    }

    /**
     * BLAKE2b computed natively at {@code outLen} bytes, which differs from a
     * truncated 64-byte digest.
     *
     * @param msg    the message
     * @param key    the key, 16 to 64 bytes, or empty for a plain digest
     * @param outLen the digest length, 1 to 64
     * @return the {@code outLen}-byte digest
     * @throws CipherBirdException ARGUMENT for a length out of range
     */
    public byte[] blake2bKeyed(byte[] msg, byte[] key, int outLen) {
        return engine.bytes("cipherbird_blake2b_keyed", msg, key, (long) outLen);
    }

    /**
     * BLAKE3 with a 32-byte digest.
     *
     * @param msg the message
     * @return the 32-byte digest
     * @throws CipherBirdException UNAVAILABLE when the engine was built without BLAKE3
     */
    public byte[] blake3(byte[] msg) {
        return blake3(msg, DIGEST_BYTES);
    }

    /**
     * BLAKE3 with a digest of any length (the extendable output).
     *
     * @param msg    the message
     * @param outLen the digest length, 1 or more
     * @return the {@code outLen}-byte digest
     * @throws CipherBirdException UNAVAILABLE when the engine was built without BLAKE3
     */
    public byte[] blake3(byte[] msg, int outLen) {
        return engine.bytes("cipherbird_blake3", msg, positive(outLen, "BLAKE3 output length"));
    }

    /**
     * Keyed BLAKE3, a MAC, with a 32-byte digest.
     *
     * @param msg the message
     * @param key the 32-byte key
     * @return the 32-byte digest
     * @throws CipherBirdException ARGUMENT for a key that is not 32 bytes
     */
    public byte[] blake3Keyed(byte[] msg, byte[] key) {
        return blake3Keyed(msg, key, DIGEST_BYTES);
    }

    /**
     * Keyed BLAKE3, a MAC, with a digest of any length.
     *
     * @param msg    the message
     * @param key    the 32-byte key
     * @param outLen the digest length, 1 or more
     * @return the {@code outLen}-byte digest
     * @throws CipherBirdException ARGUMENT for a key that is not 32 bytes
     */
    public byte[] blake3Keyed(byte[] msg, byte[] key, int outLen) {
        return engine.bytes("cipherbird_blake3_keyed", msg, key, positive(outLen, "BLAKE3 output length"));
    }

    /**
     * BLAKE3 key derivation: a 32-byte key from input key material under a
     * context string that names its purpose.
     *
     * @param context a constant, unique string such as "my-app 2026 session key"
     * @param ikm     the input key material
     * @return the 32-byte key
     * @throws IllegalArgumentException when {@code context} contains U+0000
     */
    public byte[] blake3DeriveKey(String context, byte[] ikm) {
        return blake3DeriveKey(context, ikm, DIGEST_BYTES);
    }

    /**
     * BLAKE3 key derivation with an output of any length.
     *
     * @param context a constant, unique string that names the purpose
     * @param ikm     the input key material
     * @param outLen  the key length, 1 or more
     * @return the {@code outLen}-byte key
     * @throws IllegalArgumentException when {@code context} contains U+0000
     */
    public byte[] blake3DeriveKey(String context, byte[] ikm, int outLen) {
        Arg.Text ctx = Arg.text(context.getBytes(StandardCharsets.UTF_8), "BLAKE3 context");
        return engine.bytes("cipherbird_blake3_derive_key", ctx, ikm, positive(outLen, "BLAKE3 output length"));
    }

    /**
     * HMAC-SHA256.
     *
     * @param msg the message
     * @param key the key, at least 32 bytes
     * @return the 32-byte MAC
     * @throws CipherBirdException FORMAT for a key shorter than 32 bytes
     */
    public byte[] hmacSha256(byte[] msg, byte[] key) {
        return engine.bytes("cipherbird_hmac_sha256", msg, key);
    }

    /**
     * Checks an HMAC-SHA256 in constant time.
     *
     * @param msg the message
     * @param mac the MAC to check
     * @param key the key
     * @return true when {@code mac} is the HMAC-SHA256 of {@code msg} under {@code key}
     */
    public boolean hmacSha256Verify(byte[] msg, byte[] mac, byte[] key) {
        return engine.holds("cipherbird_hmac_sha256_verify", msg, mac, key);
    }

    /**
     * HMAC-SHA512.
     *
     * @param msg the message
     * @param key the key
     * @return the 64-byte MAC
     */
    public byte[] hmacSha512(byte[] msg, byte[] key) {
        return engine.bytes("cipherbird_hmac_sha512", msg, key);
    }

    /**
     * Checks an HMAC-SHA512 in constant time.
     *
     * @param msg the message
     * @param mac the MAC to check
     * @param key the key
     * @return true when {@code mac} is the HMAC-SHA512 of {@code msg} under {@code key}
     */
    public boolean hmacSha512Verify(byte[] msg, byte[] mac, byte[] key) {
        return engine.holds("cipherbird_hmac_sha512_verify", msg, mac, key);
    }

    /**
     * HKDF-SHA256 (RFC 5869), extract then expand.
     *
     * @param ikm    the input key material
     * @param salt   the salt, may be empty
     * @param info   the context and application information, may be empty
     * @param outLen the output length, at most 8160
     * @return the {@code outLen}-byte output key material
     * @throws CipherBirdException ARGUMENT for a length out of range
     */
    public byte[] hkdfDerive(byte[] ikm, byte[] salt, byte[] info, int outLen) {
        return engine.bytes("cipherbird_hkdf_derive", ikm, salt, info, (long) outLen);
    }

    /**
     * Hashes a password for storage with Argon2id, as a PHC string. The cost is
     * {@code ops} passes over {@code memoryBytes} of memory: memory is what
     * makes guessing expensive, so use as much as the slowest device can bear.
     * 2 passes over 64 MiB suits interactive logins; 4 over 1 GiB suits rare,
     * high-value secrets.
     *
     * @param password    the password; its UTF-8 copy is wiped after the call
     * @param ops         the passes, 1 or more
     * @param memoryBytes the memory in bytes, at least 8192
     * @return a string such as {@code $argon2id$v=19$m=65536,t=2,p=1$...}
     * @throws IllegalArgumentException when the password contains U+0000
     * @throws CipherBirdException      FAILED for costs below the minimum
     */
    public String argon2idHashStr(String password, long ops, long memoryBytes) {
        byte[] pw = password.getBytes(StandardCharsets.UTF_8);
        try {
            return argon2idHashStr(pw, ops, memoryBytes);
        } finally {
            Arrays.fill(pw, (byte) 0);
        }
    }

    /**
     * {@link #argon2idHashStr(String, long, long)} for a password held as UTF-8 bytes.
     *
     * @param password    the password as UTF-8 bytes, without a NUL byte
     * @param ops         the passes, 1 or more
     * @param memoryBytes the memory in bytes, at least 8192
     * @return the PHC string
     * @throws IllegalArgumentException when the password contains a NUL byte
     * @throws CipherBirdException      FAILED for costs below the minimum
     */
    public String argon2idHashStr(byte[] password, long ops, long memoryBytes) {
        Arg.Text pw = Arg.text(password, "password");
        byte[] phc = engine.bytes("cipherbird_argon2id_hash_str", pw, ops, memoryBytes);
        return new String(phc, StandardCharsets.US_ASCII);
    }

    /**
     * Checks a password against a PHC string from {@link #argon2idHashStr}.
     *
     * @param password the password; its UTF-8 copy is wiped after the call
     * @param phc      the stored PHC string
     * @return true when the password matches
     * @throws IllegalArgumentException when either string contains U+0000
     */
    public boolean argon2idVerifyStr(String password, String phc) {
        byte[] pw = password.getBytes(StandardCharsets.UTF_8);
        try {
            return argon2idVerifyStr(pw, phc);
        } finally {
            Arrays.fill(pw, (byte) 0);
        }
    }

    /**
     * {@link #argon2idVerifyStr(String, String)} for a password held as UTF-8 bytes.
     *
     * @param password the password as UTF-8 bytes, without a NUL byte
     * @param phc      the stored PHC string
     * @return true when the password matches
     * @throws IllegalArgumentException when either input contains a NUL
     */
    public boolean argon2idVerifyStr(byte[] password, String phc) {
        Arg.Text pw = Arg.text(password, "password");
        Arg.Text stored = Arg.text(phc.getBytes(StandardCharsets.UTF_8), "PHC string");
        return engine.holds("cipherbird_argon2id_verify_str", pw, stored);
    }

    /**
     * Stretches a password into a key with Argon2id. The same password, salt
     * and costs always give the same key. See
     * {@link #argon2idHashStr(String, long, long)} for choosing the costs.
     *
     * @param password    the password; its UTF-8 copy is wiped after the call
     * @param salt        a random salt of 16 bytes, stored next to what the key protects
     * @param keyLen      the key length in bytes
     * @param ops         the passes, 1 or more
     * @param memoryBytes the memory in bytes, at least 8192
     * @return the {@code keyLen}-byte key
     * @throws IllegalArgumentException when the password contains U+0000
     * @throws CipherBirdException      for a salt, length or cost out of range
     */
    public byte[] argon2idDerive(String password, byte[] salt, int keyLen, long ops, long memoryBytes) {
        byte[] pw = password.getBytes(StandardCharsets.UTF_8);
        try {
            return argon2idDerive(pw, salt, keyLen, ops, memoryBytes);
        } finally {
            Arrays.fill(pw, (byte) 0);
        }
    }

    /**
     * {@link #argon2idDerive(String, byte[], int, long, long)} for a password held as UTF-8 bytes.
     *
     * @param password    the password as UTF-8 bytes, without a NUL byte
     * @param salt        a random salt of 16 bytes
     * @param keyLen      the key length in bytes
     * @param ops         the passes, 1 or more
     * @param memoryBytes the memory in bytes, at least 8192
     * @return the {@code keyLen}-byte key
     * @throws IllegalArgumentException when the password contains a NUL byte
     * @throws CipherBirdException      for a salt, length or cost out of range
     */
    public byte[] argon2idDerive(byte[] password, byte[] salt, int keyLen, long ops, long memoryBytes) {
        Arg.Text pw = Arg.text(password, "password");
        return engine.bytes("cipherbird_argon2id_derive", pw, salt, (long) keyLen, ops, memoryBytes);
    }

    /**
     * XChaCha20-Poly1305 with a random nonce and no associated data.
     *
     * @param plaintext the message
     * @param key       the 32-byte key
     * @return nonce (24 bytes), ciphertext and tag (16 bytes)
     * @throws CipherBirdException ARGUMENT for a key that is not 32 bytes
     */
    public byte[] xchacha20Encrypt(byte[] plaintext, byte[] key) {
        return xchacha20Encrypt(plaintext, key, EMPTY);
    }

    /**
     * XChaCha20-Poly1305 with a random nonce, binding associated data.
     *
     * @param plaintext the message
     * @param key       the 32-byte key
     * @param aad       data that is authenticated but not encrypted; the same bytes are needed to decrypt
     * @return nonce (24 bytes), ciphertext and tag (16 bytes)
     * @throws CipherBirdException ARGUMENT for a key that is not 32 bytes
     */
    public byte[] xchacha20Encrypt(byte[] plaintext, byte[] key, byte[] aad) {
        return engine.bytes("cipherbird_xchacha20_encrypt", plaintext, key, aad);
    }

    /**
     * Opens {@link #xchacha20Encrypt(byte[], byte[])} output.
     *
     * @param ciphertext the sealed message
     * @param key        the 32-byte key
     * @return the plaintext
     * @throws CipherBirdException VERIFY for a wrong key or a changed byte
     */
    public byte[] xchacha20Decrypt(byte[] ciphertext, byte[] key) {
        return xchacha20Decrypt(ciphertext, key, EMPTY);
    }

    /**
     * Opens {@link #xchacha20Encrypt(byte[], byte[], byte[])} output.
     *
     * @param ciphertext the sealed message
     * @param key        the 32-byte key
     * @param aad        the associated data it was sealed with
     * @return the plaintext
     * @throws CipherBirdException VERIFY for a wrong key, wrong associated data or a changed byte
     */
    public byte[] xchacha20Decrypt(byte[] ciphertext, byte[] key, byte[] aad) {
        return engine.bytes("cipherbird_xchacha20_decrypt", ciphertext, key, aad);
    }

    /**
     * Whether this machine can run AES-256-GCM, which the engine runs only on
     * CPUs with AES instructions.
     *
     * @return true when the AES-256-GCM methods work here
     */
    public boolean aes256gcmAvailable() {
        return engine.intValue("cipherbird_aes256gcm_available") != 0;
    }

    /**
     * AES-256-GCM with a random nonce and no associated data.
     *
     * @param plaintext the message
     * @param key       the 32-byte key
     * @return nonce (12 bytes), ciphertext and tag (16 bytes)
     * @throws CipherBirdException UNAVAILABLE when {@link #aes256gcmAvailable()} is false
     */
    public byte[] aes256gcmEncrypt(byte[] plaintext, byte[] key) {
        return aes256gcmEncrypt(plaintext, key, EMPTY);
    }

    /**
     * AES-256-GCM with a random nonce, binding associated data.
     *
     * @param plaintext the message
     * @param key       the 32-byte key
     * @param aad       data that is authenticated but not encrypted
     * @return nonce (12 bytes), ciphertext and tag (16 bytes)
     * @throws CipherBirdException UNAVAILABLE when {@link #aes256gcmAvailable()} is false
     */
    public byte[] aes256gcmEncrypt(byte[] plaintext, byte[] key, byte[] aad) {
        return engine.bytes("cipherbird_aes256gcm_encrypt", plaintext, key, aad);
    }

    /**
     * Opens {@link #aes256gcmEncrypt(byte[], byte[])} output.
     *
     * @param ciphertext the sealed message
     * @param key        the 32-byte key
     * @return the plaintext
     * @throws CipherBirdException VERIFY for a wrong key or a changed byte
     */
    public byte[] aes256gcmDecrypt(byte[] ciphertext, byte[] key) {
        return aes256gcmDecrypt(ciphertext, key, EMPTY);
    }

    /**
     * Opens {@link #aes256gcmEncrypt(byte[], byte[], byte[])} output.
     *
     * @param ciphertext the sealed message
     * @param key        the 32-byte key
     * @param aad        the associated data it was sealed with
     * @return the plaintext
     * @throws CipherBirdException VERIFY for a wrong key, wrong associated data or a changed byte
     */
    public byte[] aes256gcmDecrypt(byte[] ciphertext, byte[] key, byte[] aad) {
        return engine.bytes("cipherbird_aes256gcm_decrypt", ciphertext, key, aad);
    }

    /**
     * A key-committing AEAD: the ciphertext opens under exactly one key, which
     * closes partitioning-oracle attacks.
     *
     * @param plaintext the message
     * @param key       the 32-byte key
     * @param aad       data that is authenticated but not encrypted
     * @return the sealed message
     * @throws CipherBirdException ARGUMENT for a key that is not 32 bytes
     */
    public byte[] committingEncrypt(byte[] plaintext, byte[] key, byte[] aad) {
        return engine.bytes("cipherbird_committing_encrypt", plaintext, key, aad);
    }

    /**
     * Opens {@link #committingEncrypt} output.
     *
     * @param ciphertext the sealed message
     * @param key        the 32-byte key
     * @param aad        the associated data it was sealed with
     * @return the plaintext
     * @throws CipherBirdException VERIFY for a wrong key, wrong associated data or a changed byte
     */
    public byte[] committingDecrypt(byte[] ciphertext, byte[] key, byte[] aad) {
        return engine.bytes("cipherbird_committing_decrypt", ciphertext, key, aad);
    }

    /**
     * MolecularVault: XChaCha20-Poly1305 inside AES-256-GCM-SIV inside a
     * key-committing layer, each under its own key derived from {@code key}.
     *
     * @param plaintext the message
     * @param key       the 32-byte full-entropy master key
     * @param aad       data that is authenticated but not encrypted
     * @return the envelope
     * @throws CipherBirdException ARGUMENT for a key that is not 32 bytes;
     *                             UNAVAILABLE when the engine was built without OpenSSL
     */
    public byte[] molecularSealWithKey(byte[] plaintext, byte[] key, byte[] aad) {
        return engine.bytes("cipherbird_molecular_seal_with_key", plaintext, key, aad);
    }

    /**
     * Opens {@link #molecularSealWithKey} output.
     *
     * @param envelope the envelope
     * @param key      the 32-byte master key
     * @param aad      the associated data it was sealed with
     * @return the plaintext
     * @throws CipherBirdException VERIFY for a wrong key, wrong associated data or a changed byte
     */
    public byte[] molecularOpenWithKey(byte[] envelope, byte[] key, byte[] aad) {
        return engine.bytes("cipherbird_molecular_open_with_key", envelope, key, aad);
    }

    /**
     * An X25519 key pair for Diffie-Hellman key agreement.
     *
     * @return 32-byte public and secret keys
     */
    public KeyPair x25519Keygen() {
        return pair(engine.pair("cipherbird_x25519_keygen", KEYPAIR_FREE));
    }

    /**
     * The X25519 shared secret of our secret key and their public key. Both
     * sides compute the same value; hash it or feed it to {@link #hkdfDerive}
     * before using it as a key.
     *
     * @param ourSecret   our 32-byte secret key
     * @param theirPublic their 32-byte public key
     * @return the 32-byte shared secret
     * @throws CipherBirdException ARGUMENT for a key of the wrong length;
     *                             FAILED for a low-order public key
     */
    public byte[] x25519SharedSecret(byte[] ourSecret, byte[] theirPublic) {
        return engine.bytes("cipherbird_x25519_shared_secret", ourSecret, theirPublic);
    }

    /**
     * An Ed25519 signing key pair from the secure random source.
     *
     * @return a 32-byte public key and a 64-byte secret key
     */
    public KeyPair ed25519Keygen() {
        return pair(engine.pair("cipherbird_ed25519_keygen", KEYPAIR_FREE));
    }

    /**
     * The Ed25519 key pair of a seed, deterministically.
     *
     * @param seed the 32-byte seed
     * @return a 32-byte public key and a 64-byte secret key
     * @throws CipherBirdException ARGUMENT for a seed that is not 32 bytes
     */
    public KeyPair ed25519KeygenFromSeed(byte[] seed) {
        return pair(engine.pair("cipherbird_ed25519_keygen_from_seed", KEYPAIR_FREE, seed));
    }

    /**
     * An Ed25519 signature.
     *
     * @param msg       the message
     * @param secretKey the 64-byte secret key
     * @return the 64-byte signature
     * @throws CipherBirdException ARGUMENT for a secret key that is not 64 bytes
     */
    public byte[] ed25519Sign(byte[] msg, byte[] secretKey) {
        return engine.bytes("cipherbird_ed25519_sign", msg, secretKey);
    }

    /**
     * Checks an Ed25519 signature.
     *
     * @param msg       the message
     * @param sig       the signature
     * @param publicKey the 32-byte public key
     * @return true when {@code sig} is a valid signature of {@code msg}; false
     *         when it is not or an argument is malformed
     */
    public boolean ed25519Verify(byte[] msg, byte[] sig, byte[] publicKey) {
        return engine.holds("cipherbird_ed25519_verify", msg, sig, publicKey);
    }

    /**
     * Whether the loaded engine can sign with P-256.
     *
     * @return true when the P-256 methods work with this engine
     */
    public boolean p256Available() {
        return engine.intValue("cipherbird_p256_available") != 0;
    }

    /**
     * A P-256 (secp256r1) key pair for ECDSA with SHA-256 (ES256).
     *
     * @return a 65-byte uncompressed public key and a 32-byte secret key
     * @throws CipherBirdException UNAVAILABLE when {@link #p256Available()} is false
     */
    public KeyPair p256GenerateKey() {
        return pair(engine.pair("cipherbird_p256_keygen", KEYPAIR_FREE));
    }

    /**
     * The public key of a P-256 secret key.
     *
     * @param secretKey the 32-byte secret key
     * @return the 65-byte uncompressed public key
     * @throws CipherBirdException ARGUMENT for an invalid secret key
     */
    public byte[] p256PublicKey(byte[] secretKey) {
        return engine.bytes("cipherbird_p256_public_key", secretKey);
    }

    /**
     * An ES256 signature: ECDSA over SHA-256 of the message, with RFC 6979 nonces.
     * The secret key comes first, as in the other CipherBird bindings.
     *
     * @param secretKey the 32-byte secret key
     * @param message   the message, hashed by this call
     * @return the 64-byte signature, r || s
     * @throws CipherBirdException ARGUMENT for an invalid secret key;
     *                             UNAVAILABLE when {@link #p256Available()} is false
     */
    public byte[] p256Sign(byte[] secretKey, byte[] message) {
        return engine.bytes("cipherbird_p256_sign", secretKey, message);
    }

    /**
     * Checks an ES256 signature.
     *
     * @param publicKey the 65-byte uncompressed public key
     * @param message   the message
     * @param signature the 64-byte signature, r || s
     * @return true when the signature is valid; false when it is not or an argument is malformed
     */
    public boolean p256Verify(byte[] publicKey, byte[] message, byte[] signature) {
        return engine.holds("cipherbird_p256_verify", publicKey, message, signature);
    }

    /**
     * A secp256k1 key pair, the curve of Bitcoin and Ethereum.
     *
     * @return a 65-byte uncompressed public key and a 32-byte secret key
     * @throws CipherBirdException UNAVAILABLE when the engine was built without secp256k1
     */
    public KeyPair secp256k1Keygen() {
        return pair(engine.pair("cipherbird_secp256k1_keygen", KEYPAIR_FREE));
    }

    /**
     * The public key of a secp256k1 secret key.
     *
     * @param secretKey  the 32-byte secret key
     * @param compressed true for the 33-byte compressed form, false for the 65-byte form
     * @return the public key
     * @throws CipherBirdException ARGUMENT for an invalid secret key
     */
    public byte[] secp256k1Pubkey(byte[] secretKey, boolean compressed) {
        return engine.bytes("cipherbird_secp256k1_pubkey", secretKey, compressed ? 1 : 0);
    }

    /**
     * A recoverable secp256k1 ECDSA signature of a 32-byte digest, with an
     * RFC 6979 nonce and a low S. Hash the message first (SHA-256 for Bitcoin,
     * Keccak-256 for Ethereum).
     *
     * @param digest    the 32-byte digest
     * @param secretKey the 32-byte secret key
     * @return 65 bytes: r (32), s (32) and the recovery id (0 to 3)
     * @throws IllegalArgumentException when the digest is not 32 bytes
     * @throws CipherBirdException      ARGUMENT for an invalid secret key
     */
    public byte[] secp256k1Sign(byte[] digest, byte[] secretKey) {
        return engine.bytes("cipherbird_secp256k1_sign", Arg.exactly(digest, DIGEST_BYTES, "digest"), secretKey);
    }

    /**
     * Checks a secp256k1 signature; a high S is refused.
     *
     * @param digest    the 32-byte digest
     * @param sig       the 64-byte signature r || s (drop the recovery id of a {@link #secp256k1Sign} result)
     * @param publicKey the 33- or 65-byte public key
     * @return true when the signature is valid; false when it is not or an argument is malformed
     * @throws IllegalArgumentException when the digest is not 32 bytes
     */
    public boolean secp256k1Verify(byte[] digest, byte[] sig, byte[] publicKey) {
        return engine.holds("cipherbird_secp256k1_verify", Arg.exactly(digest, DIGEST_BYTES, "digest"), sig, publicKey);
    }

    /**
     * The public key that made a recoverable signature (Ethereum's ecrecover).
     *
     * @param digest the 32-byte digest
     * @param sig65  the 65-byte signature from {@link #secp256k1Sign}
     * @return the 65-byte uncompressed public key
     * @throws IllegalArgumentException when the digest is not 32 bytes or the signature not 65
     * @throws CipherBirdException      VERIFY when no key can be recovered
     */
    public byte[] secp256k1Recover(byte[] digest, byte[] sig65) {
        return engine.bytes("cipherbird_secp256k1_recover",
                Arg.exactly(digest, DIGEST_BYTES, "digest"), Arg.exactly(sig65, 65, "recoverable signature"));
    }

    /**
     * A BLS12-381 key pair (minimal-public-key variant, basic scheme).
     *
     * @return a 48-byte public key and a 32-byte secret key
     * @throws CipherBirdException UNAVAILABLE when the engine was built without BLS
     */
    public KeyPair blsKeygen() {
        return pair(engine.pair("cipherbird_bls_keygen", KEYPAIR_FREE));
    }

    /**
     * The BLS12-381 key pair of input key material, deterministically.
     *
     * @param ikm the input key material, at least 32 bytes
     * @return a 48-byte public key and a 32-byte secret key
     * @throws CipherBirdException ARGUMENT for material shorter than 32 bytes
     */
    public KeyPair blsKeygenFromIkm(byte[] ikm) {
        return pair(engine.pair("cipherbird_bls_keygen_from_ikm", KEYPAIR_FREE, ikm));
    }

    /**
     * A BLS12-381 signature.
     *
     * @param msg       the message
     * @param secretKey the 32-byte secret key
     * @return the 96-byte signature
     * @throws CipherBirdException ARGUMENT for an invalid secret key
     */
    public byte[] blsSign(byte[] msg, byte[] secretKey) {
        return engine.bytes("cipherbird_bls_sign", msg, secretKey);
    }

    /**
     * Checks a BLS12-381 signature.
     *
     * @param msg       the message
     * @param sig       the 96-byte signature
     * @param publicKey the 48-byte public key
     * @return true when the signature is valid; false when it is not or an argument is malformed
     */
    public boolean blsVerify(byte[] msg, byte[] sig, byte[] publicKey) {
        return engine.holds("cipherbird_bls_verify", msg, sig, publicKey);
    }

    /**
     * An ML-DSA-65 (FIPS 204) post-quantum signing key pair.
     *
     * @return the key pair
     */
    public KeyPair mlDsaKeygen() {
        return mlDsaKeygen(MlDsaLevel.ML_DSA_65);
    }

    /**
     * An ML-DSA (FIPS 204) post-quantum signing key pair.
     *
     * @param level the parameter set
     * @return the key pair
     */
    public KeyPair mlDsaKeygen(MlDsaLevel level) {
        return pair(engine.pair("cipherbird_ml_dsa_keygen", KEYPAIR_FREE, level.value()));
    }

    /**
     * An ML-DSA-65 signature with an empty context.
     *
     * @param msg       the message
     * @param secretKey the ML-DSA-65 secret key
     * @return the signature
     * @throws CipherBirdException ARGUMENT for a secret key of the wrong length
     */
    public byte[] mlDsaSign(byte[] msg, byte[] secretKey) {
        return mlDsaSign(msg, secretKey, MlDsaLevel.ML_DSA_65);
    }

    /**
     * An ML-DSA signature with an empty context.
     *
     * @param msg       the message
     * @param secretKey the secret key of {@code level}
     * @param level     the parameter set
     * @return the signature
     * @throws CipherBirdException ARGUMENT for a secret key of the wrong length
     */
    public byte[] mlDsaSign(byte[] msg, byte[] secretKey, MlDsaLevel level) {
        return engine.bytes("cipherbird_ml_dsa_sign", msg, secretKey, level.value());
    }

    /**
     * Checks an ML-DSA-65 signature with an empty context.
     *
     * @param msg       the message
     * @param sig       the signature
     * @param publicKey the ML-DSA-65 public key
     * @return true when the signature is valid; false when it is not or an argument is malformed
     */
    public boolean mlDsaVerify(byte[] msg, byte[] sig, byte[] publicKey) {
        return mlDsaVerify(msg, sig, publicKey, MlDsaLevel.ML_DSA_65);
    }

    /**
     * Checks an ML-DSA signature with an empty context.
     *
     * @param msg       the message
     * @param sig       the signature
     * @param publicKey the public key of {@code level}
     * @param level     the parameter set
     * @return true when the signature is valid; false when it is not or an argument is malformed
     */
    public boolean mlDsaVerify(byte[] msg, byte[] sig, byte[] publicKey, MlDsaLevel level) {
        return engine.holds("cipherbird_ml_dsa_verify", msg, sig, publicKey, level.value());
    }

    /**
     * An Ed25519 + ML-DSA-65 key pair: a forgery needs breaking both families.
     *
     * @return the key pair, each half concatenated as Ed25519 then ML-DSA-65
     */
    public KeyPair hybridSigKeygen() {
        return pair(engine.pair("cipherbird_hybrid_sig_keygen", KEYPAIR_FREE));
    }

    /**
     * A hybrid signature: Ed25519 then ML-DSA-65 over the same message.
     *
     * @param msg       the message
     * @param secretKey the hybrid secret key
     * @return the signature, Ed25519 (64 bytes) then ML-DSA-65
     * @throws CipherBirdException ARGUMENT for a secret key of the wrong length
     */
    public byte[] hybridSigSign(byte[] msg, byte[] secretKey) {
        return engine.bytes("cipherbird_hybrid_sig_sign", msg, secretKey);
    }

    /**
     * Checks a hybrid signature; both halves must hold.
     *
     * @param msg       the message
     * @param sig       the hybrid signature
     * @param publicKey the hybrid public key
     * @return true when both halves are valid; false otherwise or when an argument is malformed
     */
    public boolean hybridSigVerify(byte[] msg, byte[] sig, byte[] publicKey) {
        return engine.holds("cipherbird_hybrid_sig_verify", msg, sig, publicKey);
    }

    /**
     * An ML-KEM-768 (FIPS 203) post-quantum KEM key pair.
     *
     * @return the key pair
     */
    public KeyPair mlKemKeygen() {
        return mlKemKeygen(MlKemLevel.ML_KEM_768);
    }

    /**
     * An ML-KEM (FIPS 203) post-quantum KEM key pair.
     *
     * @param level the parameter set
     * @return the key pair
     */
    public KeyPair mlKemKeygen(MlKemLevel level) {
        return pair(engine.pair("cipherbird_ml_kem_keygen", KEYPAIR_FREE, level.value()));
    }

    /**
     * Encapsulates a fresh shared secret to an ML-KEM-768 public key.
     *
     * @param publicKey the recipient's ML-KEM-768 public key
     * @return the ciphertext to send and the 32-byte shared secret
     * @throws CipherBirdException ARGUMENT for a public key of the wrong length
     */
    public Encaps mlKemEncapsulate(byte[] publicKey) {
        return mlKemEncapsulate(publicKey, MlKemLevel.ML_KEM_768);
    }

    /**
     * Encapsulates a fresh shared secret to an ML-KEM public key.
     *
     * @param publicKey the recipient's public key of {@code level}
     * @param level     the parameter set
     * @return the ciphertext to send and the 32-byte shared secret
     * @throws CipherBirdException ARGUMENT for a public key of the wrong length
     */
    public Encaps mlKemEncapsulate(byte[] publicKey, MlKemLevel level) {
        return encaps(engine.pair("cipherbird_ml_kem_encapsulate", ENCAPS_FREE, publicKey, level.value()));
    }

    /**
     * Recovers the shared secret of an ML-KEM-768 ciphertext.
     *
     * @param ciphertext the ciphertext from {@link #mlKemEncapsulate(byte[])}
     * @param secretKey  the recipient's ML-KEM-768 secret key
     * @return the 32-byte shared secret
     * @throws CipherBirdException ARGUMENT for an input of the wrong length
     */
    public byte[] mlKemDecapsulate(byte[] ciphertext, byte[] secretKey) {
        return mlKemDecapsulate(ciphertext, secretKey, MlKemLevel.ML_KEM_768);
    }

    /**
     * Recovers the shared secret of an ML-KEM ciphertext.
     *
     * @param ciphertext the ciphertext
     * @param secretKey  the recipient's secret key of {@code level}
     * @param level      the parameter set
     * @return the 32-byte shared secret
     * @throws CipherBirdException ARGUMENT for an input of the wrong length
     */
    public byte[] mlKemDecapsulate(byte[] ciphertext, byte[] secretKey, MlKemLevel level) {
        return engine.bytes("cipherbird_ml_kem_decapsulate", ciphertext, secretKey, level.value());
    }

    /**
     * An X25519 + ML-KEM-768 hybrid KEM key pair: the shared secret stays safe
     * while either family is unbroken.
     *
     * @return the key pair, each half concatenated as X25519 then ML-KEM-768
     */
    public KeyPair hybridKemKeygen() {
        return pair(engine.pair("cipherbird_hybrid_kem_keygen", KEYPAIR_FREE));
    }

    /**
     * Encapsulates a fresh shared secret to a hybrid public key.
     *
     * @param publicKey the recipient's hybrid public key
     * @return the ciphertext to send and the 32-byte shared secret
     * @throws CipherBirdException ARGUMENT for a public key of the wrong length
     */
    public Encaps hybridKemEncapsulate(byte[] publicKey) {
        return encaps(engine.pair("cipherbird_hybrid_kem_encapsulate", ENCAPS_FREE, publicKey));
    }

    /**
     * Recovers the shared secret of a hybrid ciphertext.
     *
     * @param ciphertext the ciphertext from {@link #hybridKemEncapsulate}
     * @param secretKey  the recipient's hybrid secret key
     * @return the 32-byte shared secret
     * @throws CipherBirdException ARGUMENT for an input of the wrong length
     */
    public byte[] hybridKemDecapsulate(byte[] ciphertext, byte[] secretKey) {
        return engine.bytes("cipherbird_hybrid_kem_decapsulate", ciphertext, secretKey);
    }

    /**
     * Derives a 32-byte key from a media file, the same on every machine:
     * "the file is the key". Nothing is stored.
     *
     * @param path the file
     * @return the 32-byte key
     * @throws CipherBirdException IO when the file cannot be read; FORMAT when it is not a supported medium
     */
    public byte[] keyFromFileDeterministic(String path) {
        Arg.Text file = Arg.text(path.getBytes(StandardCharsets.UTF_8), "path");
        MemorySegment entropy = engine.handle("cipherbird_entropy_from_file_deterministic", file);
        try {
            return engine.bytes("cipherbird_entropy_symmetric_key", entropy);
        } finally {
            engine.release("cipherbird_entropy_free", entropy);
        }
    }

    /**
     * Hides a payload inside a media file. Encrypt the payload first: hiding
     * is not encryption.
     *
     * @param coverPath  the carrier, such as a PNG, WAV or PPM file
     * @param payload    the bytes to hide
     * @param outputPath where to write the carrier with the payload
     * @throws CipherBirdException IO for a file that cannot be read or written; LIMIT when the payload does not fit
     */
    public void stegoEmbed(String coverPath, byte[] payload, String outputPath) {
        engine.run("cipherbird_stego_embed", Arg.text(coverPath.getBytes(StandardCharsets.UTF_8), "path"),
                payload, Arg.text(outputPath.getBytes(StandardCharsets.UTF_8), "path"));
    }

    /**
     * Recovers a payload hidden by {@link #stegoEmbed}.
     *
     * @param stegoPath the carrier with the payload
     * @return the payload
     * @throws CipherBirdException IO for a file that cannot be read; FORMAT when it holds no payload
     */
    public byte[] stegoExtract(String stegoPath) {
        return engine.bytes("cipherbird_stego_extract", Arg.text(stegoPath.getBytes(StandardCharsets.UTF_8), "path"));
    }

    /**
     * Adds forward error correction to data.
     *
     * @param data   the data
     * @param scheme the code to apply
     * @return the encoded data
     */
    public byte[] fecEncode(byte[] data, FecScheme scheme) {
        return engine.bytes("cipherbird_fec_encode", data, scheme.id());
    }

    /**
     * Reverses {@link #fecEncode}, correcting the errors the scheme can.
     *
     * @param data           the encoded data
     * @param scheme         the code it was encoded with
     * @param originalLength the length of the data before encoding
     * @return the decoded data
     * @throws CipherBirdException FORMAT when the data is too short for {@code originalLength}
     */
    public byte[] fecDecode(byte[] data, FecScheme scheme, int originalLength) {
        return engine.bytes("cipherbird_fec_decode", data, scheme.id(), (long) originalLength);
    }

    /**
     * Starts a {@link Recipe} at a profile's settings.
     *
     * @param profile the settings to start from
     * @return a new recipe that uses this instance
     */
    public Recipe recipe(SecurityProfile profile) {
        return new Recipe(this, profile);
    }

    /**
     * Starts a {@link Recipe} at {@link SecurityProfile#MAXIMUM}.
     *
     * @return a new recipe that uses this instance
     */
    public Recipe maximumSecurity() {
        return recipe(SecurityProfile.MAXIMUM);
    }

    /**
     * Releases this instance's hold on the engine. Calls made after it throw
     * {@link IllegalStateException}. Close only when no call is in progress.
     */
    @Override
    public void close() {
        engine.close();
    }

    private static long positive(int n, String what) {
        if (n <= 0) throw new CipherBirdException(CipherBirdStatus.ARGUMENT, "cipherbird: " + what + " must be positive");
        return n;
    }

    private static KeyPair pair(byte[][] parts) {
        return new KeyPair(parts[0], parts[1]);
    }

    private static Encaps encaps(byte[][] parts) {
        return new Encaps(parts[0], parts[1]);
    }
}
