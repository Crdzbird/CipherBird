package bench;

import cipherbird.CipherBird;
import java.util.Arrays;

/** CipherBird through the JVM binding (cipherbird-jvm, Foreign Function and Memory API). */
public final class CipherBirdSuite {
    private static final String LIB = "cipherbird";
    private static final String NONCE_NOTE =
            "the binding draws a random nonce in the engine per call and returns nonce||ciphertext||tag";
    private static final byte[] NO_AAD = new byte[0];

    private final CipherBird cb;
    private final String version;

    /** Loads the engine CIPHERBIRD_LIBRARY names; {@code bindingVersion} is the jar's version. */
    public CipherBirdSuite(CipherBird cb, String bindingVersion) {
        this.cb = cb;
        cb.init();
        this.version = bindingVersion + " (engine " + cb.version() + ")";
    }

    /** The versions of the binding and the engine, as the records name them. */
    public String version() {
        return version;
    }

    /** Aborts unless every operation timed below gives a correct answer. */
    public void check() {
        Checks.sha256Abc(cb.sha256(Checks.ABC), LIB);
        byte[] key = Bench.random(32);
        byte[] msg = Bench.random(1000);
        Checks.require(Arrays.equals(cb.xchacha20Decrypt(cb.xchacha20Encrypt(msg, key, NO_AAD), key, NO_AAD), msg),
                LIB + " XChaCha20-Poly1305 round trip");
        Checks.require(Arrays.equals(cb.aes256gcmDecrypt(cb.aes256gcmEncrypt(msg, key, NO_AAD), key, NO_AAD), msg),
                LIB + " AES-256-GCM round trip");
        CipherBird.KeyPair ed = cb.ed25519Keygen();
        Checks.require(cb.ed25519Verify(msg, cb.ed25519Sign(msg, ed.secretKey()), ed.publicKey()),
                LIB + " Ed25519 sign and verify");
        CipherBird.KeyPair kem = cb.hybridKemKeygen();
        CipherBird.Encaps enc = cb.hybridKemEncapsulate(kem.publicKey());
        Checks.require(Arrays.equals(cb.hybridKemDecapsulate(enc.ciphertext(), kem.secretKey()), enc.sharedSecret()),
                LIB + " hybrid KEM agreement");
    }

    /** The Argon2id key for {@code salt}, for the cross-library check. */
    public byte[] argon2id(byte[] salt) {
        return cb.argon2idDerive(Checks.PASSWORD, salt, Sizes.KEY, 3, 65536L * 1024);
    }

    /** Times every operation the binding wraps. */
    public void run(Bench b) throws Exception {
        for (int size : Sizes.SMALL_TO_LARGE) {
            byte[] msg = Bench.random(size);
            b.measure(LIB, version, "sha256", size, "", () -> cb.sha256(msg)[0]);
        }
        byte[] key = Bench.random(32);
        for (int size : Sizes.SMALL_TO_LARGE) {
            byte[] msg = Bench.random(size);
            b.measure(LIB, version, "xchacha20poly1305", size, NONCE_NOTE,
                    () -> cb.xchacha20Encrypt(msg, key, NO_AAD).length);
            b.measure(LIB, version, "aes256gcm", size, NONCE_NOTE + "; hardware AES",
                    () -> cb.aes256gcmEncrypt(msg, key, NO_AAD).length);
        }
        byte[] sealed = cb.aes256gcmEncrypt(Bench.random(Sizes.MIB), key, NO_AAD);
        b.measure(LIB, version, "aes256gcm-open", Sizes.MIB, "", () -> cb.aes256gcmDecrypt(sealed, key, NO_AAD)[0]);
        runAsymmetric(b);
        byte[] salt = Bench.random(16);
        b.measure(LIB, version, "argon2id", Sizes.KEY, "libsodium", () -> argon2id(salt)[0]);
    }

    private void runAsymmetric(Bench b) throws Exception {
        byte[] msg = Bench.random(Sizes.SIGNED);
        CipherBird.KeyPair ed = cb.ed25519Keygen();
        byte[] sig = cb.ed25519Sign(msg, ed.secretKey());
        b.measure(LIB, version, "ed25519-keygen", 0, "", () -> cb.ed25519Keygen().publicKey()[0]);
        b.measure(LIB, version, "ed25519-sign", Sizes.SIGNED, "", () -> cb.ed25519Sign(msg, ed.secretKey())[0]);
        b.measure(LIB, version, "ed25519-verify", Sizes.SIGNED, "",
                () -> cb.ed25519Verify(msg, sig, ed.publicKey()) ? 1 : 0);
        CipherBird.KeyPair kem = cb.hybridKemKeygen();
        b.measure(LIB, version, "hybrid-kem-x25519-mlkem768", 0, "CipherBird combiner, not X-Wing", () -> {
            CipherBird.Encaps enc = cb.hybridKemEncapsulate(kem.publicKey());
            return cb.hybridKemDecapsulate(enc.ciphertext(), kem.secretKey())[0];
        });
    }
}
