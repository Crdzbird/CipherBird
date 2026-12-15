package bench;

import java.security.MessageDigest;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** The JDK's own providers for hashing, HMAC and AEAD (SUN and SunJCE). */
public final class JdkSymmetric {
    /** The library name in the records. */
    public static final String LIB = "jdk";

    private static final String INTRINSICS = "HotSpot %s intrinsics on arm64";
    private static final String NONCE_NOTE = "counter nonce, Cipher.init per message";

    private final String version = Runtime.version().toString();

    /** Aborts unless every operation timed below gives a correct answer. */
    public void check() throws Exception {
        Checks.sha256Abc(MessageDigest.getInstance("SHA-256").digest(Checks.ABC), LIB);
        byte[] key = Bench.random(32);
        byte[] msg = Bench.random(1000);
        byte[] nonce = Bench.random(12);
        for (String name : new String[] {"AES/GCM/NoPadding", "ChaCha20-Poly1305"}) {
            Cipher enc = aead(name, Cipher.ENCRYPT_MODE, key, nonce);
            Cipher dec = aead(name, Cipher.DECRYPT_MODE, key, nonce);
            Checks.require(Arrays.equals(dec.doFinal(enc.doFinal(msg)), msg), LIB + " " + name + " round trip");
        }
    }

    private static Cipher aead(String name, int mode, byte[] key, byte[] nonce) throws Exception {
        Cipher c = Cipher.getInstance(name);
        init(c, mode, key, nonce);
        return c;
    }

    private static void init(Cipher c, int mode, byte[] key, byte[] nonce) throws Exception {
        boolean gcm = c.getAlgorithm().startsWith("AES");
        SecretKeySpec spec = new SecretKeySpec(key, gcm ? "AES" : "ChaCha20");
        c.init(mode, spec, gcm ? new GCMParameterSpec(128, nonce) : new IvParameterSpec(nonce));
    }

    /** Times hashing, HMAC and the AEADs. */
    public void run(Bench b) throws Exception {
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        MessageDigest sha512 = MessageDigest.getInstance("SHA-512");
        for (int size : Sizes.SMALL_TO_LARGE) {
            byte[] msg = Bench.random(size);
            b.measure(LIB, version, "sha256", size, INTRINSICS.formatted("SHA-256"), () -> sha256.digest(msg)[0]);
        }
        for (int size : Sizes.KIB_AND_MIB) {
            byte[] msg = Bench.random(size);
            b.measure(LIB, version, "sha512", size, INTRINSICS.formatted("SHA-512"), () -> sha512.digest(msg)[0]);
        }
        Mac hmac = Mac.getInstance("HmacSHA256");
        hmac.init(new SecretKeySpec(Bench.random(32), "HmacSHA256"));
        byte[] macMsg = Bench.random(Sizes.KIB);
        b.measure(LIB, version, "hmac-sha256", Sizes.KIB, "", () -> hmac.doFinal(macMsg)[0]);
        runAead(b, "chacha20poly1305-ietf", "ChaCha20-Poly1305", "ChaCha20 and Poly1305");
        runAead(b, "aes256gcm", "AES/GCM/NoPadding", "AES and GHASH");
        byte[] key = Bench.random(32);
        byte[] nonce = Bench.random(12);
        byte[] sealed = aead("AES/GCM/NoPadding", Cipher.ENCRYPT_MODE, key, nonce).doFinal(Bench.random(Sizes.MIB));
        Cipher open = Cipher.getInstance("AES/GCM/NoPadding");
        b.measure(LIB, version, "aes256gcm-open", Sizes.MIB, INTRINSICS.formatted("AES and GHASH"), () -> {
            init(open, Cipher.DECRYPT_MODE, key, nonce);
            return open.doFinal(sealed)[0];
        });
    }

    private void runAead(Bench b, String op, String name, String intrinsics) throws Exception {
        byte[] key = Bench.random(32);
        byte[] nonce = Bench.random(12);
        Cipher c = Cipher.getInstance(name);
        String notes = NONCE_NOTE + "; " + INTRINSICS.formatted(intrinsics);
        for (int size : Sizes.SMALL_TO_LARGE) {
            byte[] msg = Bench.random(size);
            b.measure(LIB, version, op, size, notes, () -> {
                init(c, Cipher.ENCRYPT_MODE, key, Bench.next(nonce));
                return c.doFinal(msg).length;
            });
        }
    }
}
