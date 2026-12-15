package bench;

import java.security.SecureRandom;
import java.util.Arrays;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.Signer;
import org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator;
import org.bouncycastle.crypto.generators.MLKEMKeyPairGenerator;
import org.bouncycastle.crypto.kems.MLKEMExtractor;
import org.bouncycastle.crypto.kems.MLKEMGenerator;
import org.bouncycastle.crypto.params.MLDSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLKEMKeyGenerationParameters;
import org.bouncycastle.crypto.params.MLKEMParameters;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.bouncycastle.crypto.signers.MLDSASigner;

/** Bouncy Castle's lightweight API for ML-KEM-768 and ML-DSA-65 (pure Java). */
public final class BouncyPq {
    private static final String LIB = BouncySymmetric.LIB;
    private static final String VERSION = BouncySymmetric.VERSION;
    private static final String PURE = "pure Java";
    private static final SecureRandom RANDOM = new SecureRandom();

    private final MLKEMKeyPairGenerator kemGen = new MLKEMKeyPairGenerator();
    private final MLDSAKeyPairGenerator dsaGen = new MLDSAKeyPairGenerator();

    /** Sets up the ML-KEM-768 and ML-DSA-65 key generators. */
    public BouncyPq() {
        kemGen.init(new MLKEMKeyGenerationParameters(RANDOM, MLKEMParameters.ml_kem_768));
        dsaGen.init(new MLDSAKeyGenerationParameters(RANDOM, MLDSAParameters.ml_dsa_65));
    }

    /** Aborts unless every operation timed below gives a correct answer. */
    public void check() throws Exception {
        AsymmetricCipherKeyPair kem = kemGen.generateKeyPair();
        SecretWithEncapsulation enc = new MLKEMGenerator(RANDOM).generateEncapsulated(kem.getPublic());
        byte[] dec = new MLKEMExtractor((MLKEMPrivateKeyParameters) kem.getPrivate()).extractSecret(enc.getEncapsulation());
        Checks.require(Arrays.equals(dec, enc.getSecret()), LIB + " ML-KEM-768 agreement");
        AsymmetricCipherKeyPair dsa = dsaGen.generateKeyPair();
        byte[] msg = Bench.random(Sizes.SIGNED);
        byte[] sig = BouncyAsymmetric.sign(BouncyAsymmetric.signer(MLDSASigner::new, dsa, true), msg);
        Checks.require(BouncyAsymmetric.verify(BouncyAsymmetric.signer(MLDSASigner::new, dsa, false), msg, sig),
                LIB + " ML-DSA-65");
    }

    /** Times ML-KEM-768 and ML-DSA-65. */
    public void run(Bench b) throws Exception {
        AsymmetricCipherKeyPair kem = kemGen.generateKeyPair();
        MLKEMGenerator encapsulator = new MLKEMGenerator(RANDOM);
        MLKEMExtractor decapsulator = new MLKEMExtractor((MLKEMPrivateKeyParameters) kem.getPrivate());
        byte[] ct = encapsulator.generateEncapsulated(kem.getPublic()).getEncapsulation();
        b.measure(LIB, VERSION, "mlkem768-keygen", 0, PURE, () -> kemGen.generateKeyPair().hashCode());
        b.measure(LIB, VERSION, "mlkem768-encaps", 0, PURE,
                () -> encapsulator.generateEncapsulated(kem.getPublic()).getSecret()[0]);
        b.measure(LIB, VERSION, "mlkem768-decaps", 0, PURE, () -> decapsulator.extractSecret(ct)[0]);
        AsymmetricCipherKeyPair dsa = dsaGen.generateKeyPair();
        Signer s = BouncyAsymmetric.signer(MLDSASigner::new, dsa, true);
        Signer v = BouncyAsymmetric.signer(MLDSASigner::new, dsa, false);
        byte[] msg = Bench.random(Sizes.SIGNED);
        byte[] sig = BouncyAsymmetric.sign(s, msg);
        b.measure(LIB, VERSION, "mldsa65-keygen", 0, PURE, () -> dsaGen.generateKeyPair().hashCode());
        b.measure(LIB, VERSION, "mldsa65-sign", Sizes.SIGNED, PURE, () -> BouncyAsymmetric.sign(s, msg)[0]);
        b.measure(LIB, VERSION, "mldsa65-verify", Sizes.SIGNED, PURE,
                () -> BouncyAsymmetric.verify(v, msg, sig) ? 1 : 0);
    }
}
