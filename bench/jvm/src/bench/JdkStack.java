package bench;

import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KEM;
import javax.crypto.KeyAgreement;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;

/** The JDK's providers as a FlowStack, with Argon2id and HKDF from Bouncy Castle. */
public final class JdkStack implements FlowStack {
    /** How the flows use the two libraries. */
    public static final String NOTES = "the JDK's providers; Argon2id and HKDF are Bouncy Castle's (JDK 24 has no "
            + "Argon2id and HKDF only as a preview); the hybrid KEM is X25519 and ML-KEM-768 combined with HKDF-SHA256";

    private static final int NONCE = 12;
    private static final int TAG = 16;
    private static final String ES256 = "SHA256withECDSAinP1363Format";

    /** The JDK's stateful objects, one set per thread. */
    private final class Context {
        private final SecureRandom random = new SecureRandom();
        private final Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
        private final MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        private final Signature edSign = Signature.getInstance("Ed25519");
        private final Signature edVerify = Signature.getInstance("Ed25519");
        private final Signature p256Sign = Signature.getInstance(ES256);
        private final Signature p256Verify = Signature.getInstance(ES256);

        private Context() throws Exception {
            edSign.initSign(ed.getPrivate());
            edVerify.initVerify(ed.getPublic());
            p256Sign.initSign(p256.getPrivate());
            p256Verify.initVerify(p256.getPublic());
        }
    }

    private final KeyPair ed = JdkAsymmetric.generator("Ed25519").generateKeyPair();
    private final KeyPair p256 = JdkAsymmetric.generator("P-256").generateKeyPair();
    private final KeyPair x25519 = JdkAsymmetric.generator("X25519").generateKeyPair();
    private final KEM.Encapsulator encapsulator;
    private final KEM.Decapsulator decapsulator;
    private final ThreadLocal<Context> contexts = ThreadLocal.withInitial(this::context);

    /** Fresh keys. */
    public JdkStack() throws Exception {
        KeyPair kem = JdkAsymmetric.generator("ML-KEM-768").generateKeyPair();
        encapsulator = KEM.getInstance("ML-KEM").newEncapsulator(kem.getPublic());
        decapsulator = KEM.getInstance("ML-KEM").newDecapsulator(kem.getPrivate());
    }

    private Context context() {
        try {
            return new Context();
        } catch (Exception e) {
            throw new IllegalStateException("jdk flow context", e);
        }
    }

    @Override
    public byte[] derive(byte[] password, byte[] salt) {
        return BouncySymmetric.argon2id(password, salt);
    }

    @Override
    public byte[] seal(byte[] key, byte[] data, int from, int length) throws Exception {
        Context c = contexts.get();
        byte[] nonce = new byte[NONCE];
        c.random.nextBytes(nonce);
        byte[] out = Arrays.copyOf(nonce, NONCE + length + TAG);
        c.gcm.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(8 * TAG, nonce));
        int n = c.gcm.doFinal(data, from, length, out, NONCE);
        Checks.require(n == length + TAG, "jdk flow seal");
        return out;
    }

    @Override
    public byte[] open(byte[] key, byte[] data, int from, int length) throws Exception {
        Cipher gcm = contexts.get().gcm;
        gcm.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(8 * TAG, data, from, NONCE));
        return gcm.doFinal(data, from + NONCE, length - NONCE);
    }

    @Override
    public byte[] sha256(byte[] data, int from, int length) {
        MessageDigest d = contexts.get().sha256;
        d.update(data, from, length);
        return d.digest();
    }

    @Override
    public byte[] sign(byte[] msg) throws Exception {
        return JdkAsymmetric.sign(contexts.get().edSign, msg);
    }

    @Override
    public boolean verify(byte[] msg, byte[] sig) throws Exception {
        return JdkAsymmetric.verify(contexts.get().edVerify, msg, sig);
    }

    @Override
    public byte[] signP256(byte[] msg) throws Exception {
        return JdkAsymmetric.sign(contexts.get().p256Sign, msg);
    }

    @Override
    public boolean verifyP256(byte[] msg, byte[] sig) throws Exception {
        return JdkAsymmetric.verify(contexts.get().p256Verify, msg, sig);
    }

    /** The ciphertext is ML-KEM's, then the fresh X25519 public key in its X.509 encoding. */
    @Override
    public Encapsulated encaps() throws Exception {
        KeyPair fresh = KeyPairGenerator.getInstance("X25519").generateKeyPair();
        KEM.Encapsulated sent = encapsulator.encapsulate();
        byte[] key = combine(sent.key().getEncoded(), agree(fresh.getPrivate(), x25519.getPublic()));
        return new Encapsulated(concat(sent.encapsulation(), fresh.getPublic().getEncoded()), key);
    }

    @Override
    public byte[] decaps(byte[] ciphertext) throws Exception {
        int kemBytes = decapsulator.encapsulationSize();
        byte[] peer = Arrays.copyOfRange(ciphertext, kemBytes, ciphertext.length);
        PublicKey fresh = KeyFactory.getInstance("X25519").generatePublic(new X509EncodedKeySpec(peer));
        byte[] secret = decapsulator.decapsulate(Arrays.copyOf(ciphertext, kemBytes)).getEncoded();
        return combine(secret, agree(x25519.getPrivate(), fresh));
    }

    private static byte[] agree(PrivateKey own, PublicKey peer) throws Exception {
        KeyAgreement ka = KeyAgreement.getInstance("X25519");
        ka.init(own);
        ka.doPhase(peer, true);
        return ka.generateSecret();
    }

    private static byte[] combine(byte[] kemSecret, byte[] dhSecret) {
        HKDFBytesGenerator hkdf = new HKDFBytesGenerator(new SHA256Digest());
        hkdf.init(new HKDFParameters(concat(kemSecret, dhSecret), null, null));
        byte[] out = new byte[Sizes.KEY];
        hkdf.generateBytes(out, 0, out.length);
        return out;
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }
}
