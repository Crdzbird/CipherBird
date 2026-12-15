package bench;

import java.security.SecureRandom;
import java.util.Arrays;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.Signer;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.modes.AEADCipher;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.signers.DSADigestSigner;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.bouncycastle.crypto.signers.PlainDSAEncoding;
import org.bouncycastle.pqc.crypto.xwing.XWingKEMExtractor;
import org.bouncycastle.pqc.crypto.xwing.XWingKEMGenerator;
import org.bouncycastle.pqc.crypto.xwing.XWingKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.xwing.XWingKeyPairGenerator;
import org.bouncycastle.pqc.crypto.xwing.XWingPrivateKeyParameters;

/** Bouncy Castle's lightweight API as a FlowStack. */
public final class BouncyStack implements FlowStack {
    /** How the flows use the library. */
    public static final String NOTES = "lightweight API, pure Java; the hybrid KEM is X-Wing";

    private static final int NONCE = 12;
    private static final int TAG = 16;

    /** Bouncy Castle's stateful objects, one set per thread. */
    private final class Context {
        private final SecureRandom random = new SecureRandom();
        private final AEADCipher gcm = BouncySymmetric.gcm();
        private final SHA256Digest sha256 = new SHA256Digest();
        private final Signer edSign = BouncyAsymmetric.signer(Ed25519Signer::new, ed, true);
        private final Signer edVerify = BouncyAsymmetric.signer(Ed25519Signer::new, ed, false);
        private final Signer p256Sign = BouncyAsymmetric.signer(BouncyStack::es256, p256, true);
        private final Signer p256Verify = BouncyAsymmetric.signer(BouncyStack::es256, p256, false);
    }

    private final AsymmetricCipherKeyPair ed = BouncyAsymmetric.generator("Ed25519").generateKeyPair();
    private final AsymmetricCipherKeyPair p256 = BouncyAsymmetric.ecKeys("secp256r1");
    private final AsymmetricCipherKeyPair kem = xwingKeys();
    private final ThreadLocal<Context> contexts = ThreadLocal.withInitial(Context::new);

    private static AsymmetricCipherKeyPair xwingKeys() {
        XWingKeyPairGenerator g = new XWingKeyPairGenerator();
        g.init(new XWingKeyGenerationParameters(new SecureRandom()));
        return g.generateKeyPair();
    }

    private static Signer es256() {
        return new DSADigestSigner(BouncyAsymmetric.ecdsa(), new SHA256Digest(), PlainDSAEncoding.INSTANCE);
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
        c.gcm.init(true, new AEADParameters(new KeyParameter(key), 8 * TAG, nonce));
        int n = c.gcm.processBytes(data, from, length, out, NONCE);
        n += c.gcm.doFinal(out, NONCE + n);
        Checks.require(n == length + TAG, "bouncycastle flow seal");
        return out;
    }

    @Override
    public byte[] open(byte[] key, byte[] data, int from, int length) throws Exception {
        AEADCipher gcm = contexts.get().gcm;
        byte[] nonce = Arrays.copyOfRange(data, from, from + NONCE);
        gcm.init(false, new AEADParameters(new KeyParameter(key), 8 * TAG, nonce));
        byte[] out = new byte[length - NONCE - TAG];
        int n = gcm.processBytes(data, from + NONCE, length - NONCE, out, 0);
        n += gcm.doFinal(out, n);
        Checks.require(n == out.length, "bouncycastle flow open");
        return out;
    }

    @Override
    public byte[] sha256(byte[] data, int from, int length) {
        SHA256Digest d = contexts.get().sha256;
        d.update(data, from, length);
        byte[] out = new byte[d.getDigestSize()];
        d.doFinal(out, 0);
        return out;
    }

    @Override
    public byte[] sign(byte[] msg) throws Exception {
        return BouncyAsymmetric.sign(contexts.get().edSign, msg);
    }

    @Override
    public boolean verify(byte[] msg, byte[] sig) {
        return BouncyAsymmetric.verify(contexts.get().edVerify, msg, sig);
    }

    @Override
    public byte[] signP256(byte[] msg) throws Exception {
        return BouncyAsymmetric.sign(contexts.get().p256Sign, msg);
    }

    @Override
    public boolean verifyP256(byte[] msg, byte[] sig) {
        return BouncyAsymmetric.verify(contexts.get().p256Verify, msg, sig);
    }

    @Override
    public Encapsulated encaps() {
        SecretWithEncapsulation sent = new XWingKEMGenerator(contexts.get().random).generateEncapsulated(kem.getPublic());
        return new Encapsulated(sent.getEncapsulation(), sent.getSecret());
    }

    @Override
    public byte[] decaps(byte[] ciphertext) {
        return new XWingKEMExtractor((XWingPrivateKeyParameters) kem.getPrivate()).extractSecret(ciphertext);
    }
}
