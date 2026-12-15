package bench;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.function.Supplier;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.Blake2bDigest;
import org.bouncycastle.crypto.digests.Blake3Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.modes.AEADCipher;
import org.bouncycastle.crypto.modes.ChaCha20Poly1305;
import org.bouncycastle.crypto.modes.GCMBlockCipher;
import org.bouncycastle.crypto.modes.XChaCha20Poly1305;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.Argon2Parameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** Bouncy Castle's lightweight API for hashing, HMAC, AEAD and Argon2id (all pure Java). */
public final class BouncySymmetric {
    /** The library name in the records. */
    public static final String LIB = "bouncycastle";

    /** The bcprov version on the class path. */
    public static final String VERSION = new BouncyCastleProvider().getVersionStr();

    private static final String PURE = "pure Java";
    private static final String NONCE_NOTE = "counter nonce, init per message; pure Java";

    private static byte[] digest(Digest d, byte[] msg) {
        d.update(msg, 0, msg.length);
        byte[] out = new byte[d.getDigestSize()];
        d.doFinal(out, 0);
        return out;
    }

    private static byte[] digest(HMac mac, byte[] msg) {
        mac.update(msg, 0, msg.length);
        byte[] out = new byte[mac.getMacSize()];
        mac.doFinal(out, 0);
        return out;
    }

    private static byte[] aead(AEADCipher c, boolean encrypt, byte[] key, byte[] nonce, byte[] in) throws Exception {
        c.init(encrypt, new AEADParameters(new KeyParameter(key), 128, nonce));
        byte[] out = new byte[c.getOutputSize(in.length)];
        int n = c.processBytes(in, 0, in.length, out, 0);
        c.doFinal(out, n);
        return out;
    }

    /** AES-GCM on Bouncy Castle's own AES engine. */
    static AEADCipher gcm() {
        return GCMBlockCipher.newInstance(AESEngine.newInstance());
    }

    /** The Argon2id key for {@code salt}, for the cross-library check. */
    public static byte[] argon2id(byte[] salt) {
        return argon2id(Checks.PASSWORD.getBytes(StandardCharsets.US_ASCII), salt);
    }

    /** The Argon2id key for {@code password} and {@code salt}. */
    static byte[] argon2id(byte[] password, byte[] salt) {
        Argon2BytesGenerator g = new Argon2BytesGenerator();
        g.init(new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id).withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withIterations(3).withMemoryAsKB(65536).withParallelism(1).withSalt(salt).build());
        byte[] out = new byte[Sizes.KEY];
        g.generateBytes(password, out);
        return out;
    }

    /** Aborts unless every operation timed below gives a correct answer. */
    public void check() throws Exception {
        Checks.sha256Abc(digest(new SHA256Digest(), Checks.ABC), LIB);
        Checks.blake("BLAKE3-256", digest(new Blake3Digest(256), Checks.ABC), Checks.BLAKE3_ABC, LIB);
        Checks.blake("BLAKE2b-256", digest(new Blake2bDigest(256), Checks.ABC), Checks.BLAKE2B256_ABC, LIB);
        byte[] key = Bench.random(32);
        byte[] msg = Bench.random(1000);
        roundTrip(BouncySymmetric::gcm, 12, key, msg);
        roundTrip(ChaCha20Poly1305::new, 12, key, msg);
        roundTrip(XChaCha20Poly1305::new, 24, key, msg);
    }

    private static void roundTrip(Supplier<AEADCipher> make, int nonceLen, byte[] key, byte[] msg) throws Exception {
        byte[] nonce = Bench.random(nonceLen);
        AEADCipher c = make.get();
        byte[] sealed = aead(c, true, key, nonce, msg);
        Checks.require(Arrays.equals(aead(make.get(), false, key, nonce, sealed), msg),
                LIB + " " + c.getAlgorithmName() + " round trip");
    }

    /** Times hashing, HMAC, the AEADs and Argon2id. */
    public void run(Bench b) throws Exception {
        runHash(b, "sha256", Sizes.SMALL_TO_LARGE, SHA256Digest::new);
        runHash(b, "sha512", Sizes.KIB_AND_MIB, SHA512Digest::new);
        runHash(b, "blake2b-256", Sizes.KIB_AND_MIB, () -> new Blake2bDigest(256));
        runHash(b, "blake3-256", Sizes.KIB_AND_MIB, () -> new Blake3Digest(256));
        HMac hmac = new HMac(new SHA256Digest());
        hmac.init(new KeyParameter(Bench.random(32)));
        byte[] macMsg = Bench.random(Sizes.KIB);
        b.measure(LIB, VERSION, "hmac-sha256", Sizes.KIB, PURE, () -> digest(hmac, macMsg)[0]);
        runAead(b, "chacha20poly1305-ietf", new ChaCha20Poly1305(), 12);
        runAead(b, "xchacha20poly1305", new XChaCha20Poly1305(), 24);
        runAead(b, "aes256gcm", gcm(), 12);
        byte[] key = Bench.random(32);
        byte[] nonce = Bench.random(12);
        byte[] sealed = aead(gcm(), true, key, nonce, Bench.random(Sizes.MIB));
        AEADCipher open = gcm();
        b.measure(LIB, VERSION, "aes256gcm-open", Sizes.MIB, PURE, () -> aead(open, false, key, nonce, sealed)[0]);
        byte[] salt = Bench.random(16);
        b.measure(LIB, VERSION, "argon2id", Sizes.KEY, PURE, () -> argon2id(salt)[0]);
    }

    private void runHash(Bench b, String op, int[] sizes, Supplier<Digest> make) throws Exception {
        Digest d = make.get();
        for (int size : sizes) {
            byte[] msg = Bench.random(size);
            b.measure(LIB, VERSION, op, size, PURE, () -> digest(d, msg)[0]);
        }
    }

    private void runAead(Bench b, String op, AEADCipher c, int nonceLen) throws Exception {
        byte[] key = Bench.random(32);
        byte[] nonce = Bench.random(nonceLen);
        for (int size : Sizes.SMALL_TO_LARGE) {
            byte[] msg = Bench.random(size);
            b.measure(LIB, VERSION, op, size, NONCE_NOTE, () -> aead(c, true, key, Bench.next(nonce), msg).length);
        }
    }
}
