package bench;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import javax.crypto.KEM;
import javax.crypto.KeyAgreement;

/** The JDK's own providers for signatures, key agreement and ML-KEM (SunEC, SunJCE). */
public final class JdkAsymmetric {
    private static final String LIB = JdkSymmetric.LIB;
    private static final String PURE = "pure Java";

    private final String version = Runtime.version().toString();

    /** A key pair generator for {@code name}; "P-256" is the EC curve. */
    static KeyPairGenerator generator(String name) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance(name.equals("P-256") ? "EC" : name);
        if (name.equals("P-256")) {
            g.initialize(new ECGenParameterSpec("secp256r1"));
        }
        return g;
    }

    private static Signature signer(String alg, KeyPair kp) throws Exception {
        Signature s = Signature.getInstance(alg);
        s.initSign(kp.getPrivate());
        return s;
    }

    private static Signature verifier(String alg, KeyPair kp) throws Exception {
        Signature s = Signature.getInstance(alg);
        s.initVerify(kp.getPublic());
        return s;
    }

    /** {@code msg} signed by a Signature set up for signing. */
    static byte[] sign(Signature s, byte[] msg) throws Exception {
        s.update(msg);
        return s.sign();
    }

    /** True when {@code sig} verifies under a Signature set up for verifying. */
    static boolean verify(Signature s, byte[] msg, byte[] sig) throws Exception {
        s.update(msg);
        return s.verify(sig);
    }

    private static byte[] agree(KeyAgreement ka, KeyPair peer) throws Exception {
        ka.doPhase(peer.getPublic(), true);
        return ka.generateSecret();
    }

    private static KeyAgreement agreement(KeyPair own) throws Exception {
        KeyAgreement ka = KeyAgreement.getInstance("X25519");
        ka.init(own.getPrivate());
        return ka;
    }

    /** Aborts unless every operation timed below gives a correct answer. */
    public void check() throws Exception {
        byte[] msg = Bench.random(Sizes.SIGNED);
        String[][] schemes = {{"Ed25519", "Ed25519"}, {"P-256", "SHA256withECDSA"}, {"ML-DSA-65", "ML-DSA"}};
        for (String[] s : schemes) {
            KeyPair kp = generator(s[0]).generateKeyPair();
            Checks.require(verify(verifier(s[1], kp), msg, sign(signer(s[1], kp), msg)), LIB + " " + s[0]);
        }
        KeyPair a = generator("X25519").generateKeyPair();
        KeyPair c = generator("X25519").generateKeyPair();
        Checks.require(Arrays.equals(agree(agreement(a), c), agree(agreement(c), a)), LIB + " X25519 agreement");
        KeyPair kem = generator("ML-KEM-768").generateKeyPair();
        KEM.Encapsulated enc = KEM.getInstance("ML-KEM").newEncapsulator(kem.getPublic()).encapsulate();
        byte[] dec = KEM.getInstance("ML-KEM").newDecapsulator(kem.getPrivate()).decapsulate(enc.encapsulation())
                .getEncoded();
        Checks.require(Arrays.equals(dec, enc.key().getEncoded()), LIB + " ML-KEM-768 agreement");
    }

    /** Times the signatures, X25519 and ML-KEM. */
    public void run(Bench b) throws Exception {
        runSignature(b, "ed25519", "Ed25519", "Ed25519", PURE);
        runSignature(b, "p256", "P-256", "SHA256withECDSA", "DER signature; pure Java");
        KeyPair own = generator("X25519").generateKeyPair();
        KeyPair peer = generator("X25519").generateKeyPair();
        KeyAgreement ka = agreement(own);
        b.measure(LIB, version, "x25519", 0, PURE, () -> agree(ka, peer)[0]);
        KeyPairGenerator kemGen = generator("ML-KEM-768");
        KeyPair kem = kemGen.generateKeyPair();
        KEM.Encapsulator encapsulator = KEM.getInstance("ML-KEM").newEncapsulator(kem.getPublic());
        KEM.Decapsulator decapsulator = KEM.getInstance("ML-KEM").newDecapsulator(kem.getPrivate());
        byte[] ct = encapsulator.encapsulate().encapsulation();
        b.measure(LIB, version, "mlkem768-keygen", 0, PURE, () -> kemGen.generateKeyPair().hashCode());
        b.measure(LIB, version, "mlkem768-encaps", 0, PURE, () -> encapsulator.encapsulate().encapsulation()[0]);
        b.measure(LIB, version, "mlkem768-decaps", 0, PURE, () -> decapsulator.decapsulate(ct).hashCode());
        runSignature(b, "mldsa65", "ML-DSA-65", "ML-DSA", PURE);
    }

    private void runSignature(Bench b, String op, String keys, String alg, String notes) throws Exception {
        KeyPairGenerator gen = generator(keys);
        KeyPair kp = gen.generateKeyPair();
        Signature s = signer(alg, kp);
        Signature v = verifier(alg, kp);
        byte[] msg = Bench.random(Sizes.SIGNED);
        byte[] sig = sign(s, msg);
        if (!op.equals("p256")) {
            b.measure(LIB, version, op + "-keygen", 0, notes, () -> gen.generateKeyPair().hashCode());
        }
        b.measure(LIB, version, op + "-sign", Sizes.SIGNED, notes, () -> sign(s, msg)[0]);
        b.measure(LIB, version, op + "-verify", Sizes.SIGNED, notes, () -> verify(v, msg, sig) ? 1 : 0);
    }
}
