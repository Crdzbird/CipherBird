package bench;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.function.Supplier;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.AsymmetricCipherKeyPairGenerator;
import org.bouncycastle.crypto.Signer;
import org.bouncycastle.crypto.agreement.X25519Agreement;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.crypto.generators.BLSKeyPairGenerator;
import org.bouncycastle.crypto.generators.ECKeyPairGenerator;
import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator;
import org.bouncycastle.crypto.generators.X25519KeyPairGenerator;
import org.bouncycastle.crypto.params.BLSKeyGenerationParameters;
import org.bouncycastle.crypto.params.BLSParameters;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECKeyGenerationParameters;
import org.bouncycastle.crypto.params.Ed25519KeyGenerationParameters;
import org.bouncycastle.crypto.params.X25519KeyGenerationParameters;
import org.bouncycastle.crypto.signers.BLSSigner;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.bouncycastle.crypto.signers.HMacDSAKCalculator;

/** Bouncy Castle's lightweight API for Ed25519, X25519, ECDSA and BLS12-381 (all pure Java). */
public final class BouncyAsymmetric {
    private static final String LIB = BouncySymmetric.LIB;
    private static final String VERSION = BouncySymmetric.VERSION;
    private static final String PURE = "pure Java";
    private static final SecureRandom RANDOM = new SecureRandom();

    /** A key pair generator for Ed25519, X25519 or BLS12-381, by name. */
    static AsymmetricCipherKeyPairGenerator generator(String name) {
        return switch (name) {
            case "Ed25519" -> {
                Ed25519KeyPairGenerator g = new Ed25519KeyPairGenerator();
                g.init(new Ed25519KeyGenerationParameters(RANDOM));
                yield g;
            }
            case "X25519" -> {
                X25519KeyPairGenerator g = new X25519KeyPairGenerator();
                g.init(new X25519KeyGenerationParameters(RANDOM));
                yield g;
            }
            default -> {
                BLSKeyPairGenerator g = new BLSKeyPairGenerator();
                g.init(new BLSKeyGenerationParameters(RANDOM, BLSParameters.bls12_381));
                yield g;
            }
        };
    }

    /** {@code msg} signed with a signer set up for signing. */
    static byte[] sign(Signer s, byte[] msg) throws Exception {
        s.update(msg, 0, msg.length);
        return s.generateSignature();
    }

    /** True when {@code sig} verifies under a signer set up for verifying. */
    static boolean verify(Signer s, byte[] msg, byte[] sig) {
        s.update(msg, 0, msg.length);
        return s.verifySignature(sig);
    }

    /** A signer for {@code kp}, set up to sign or to verify. */
    static Signer signer(Supplier<Signer> make, AsymmetricCipherKeyPair kp, boolean forSigning) {
        Signer s = make.get();
        s.init(forSigning, forSigning ? kp.getPrivate() : kp.getPublic());
        return s;
    }

    /** ECDSA with RFC 6979 nonces. */
    static ECDSASigner ecdsa() {
        return new ECDSASigner(new HMacDSAKCalculator(new SHA256Digest()));
    }

    /** A key pair on {@code curve}. */
    static AsymmetricCipherKeyPair ecKeys(String curve) {
        X9ECParameters x9 = CustomNamedCurves.getByName(curve);
        ECKeyPairGenerator g = new ECKeyPairGenerator();
        g.init(new ECKeyGenerationParameters(new ECDomainParameters(x9), RANDOM));
        return g.generateKeyPair();
    }

    private static byte[] sha256(byte[] msg) {
        SHA256Digest d = new SHA256Digest();
        d.update(msg, 0, msg.length);
        byte[] out = new byte[32];
        d.doFinal(out, 0);
        return out;
    }

    private static byte[] agree(AsymmetricCipherKeyPair own, AsymmetricCipherKeyPair peer) {
        X25519Agreement a = new X25519Agreement();
        a.init(own.getPrivate());
        byte[] out = new byte[a.getAgreementSize()];
        a.calculateAgreement(peer.getPublic(), out, 0);
        return out;
    }

    /** Aborts unless every operation timed below gives a correct answer. */
    public void check() throws Exception {
        byte[] msg = Bench.random(Sizes.SIGNED);
        for (String name : new String[] {"Ed25519", "BLS12-381"}) {
            Supplier<Signer> make = name.equals("Ed25519") ? Ed25519Signer::new : BLSSigner::new;
            AsymmetricCipherKeyPair kp = generator(name).generateKeyPair();
            Checks.require(verify(signer(make, kp, false), msg, sign(signer(make, kp, true), msg)), LIB + " " + name);
        }
        for (String curve : new String[] {"secp256r1", "secp256k1"}) {
            AsymmetricCipherKeyPair kp = ecKeys(curve);
            ECDSASigner s = ecdsa();
            s.init(true, kp.getPrivate());
            BigInteger[] rs = s.generateSignature(sha256(msg));
            ECDSASigner v = ecdsa();
            v.init(false, kp.getPublic());
            Checks.require(v.verifySignature(sha256(msg), rs[0], rs[1]), LIB + " ECDSA " + curve);
        }
        AsymmetricCipherKeyPair a = generator("X25519").generateKeyPair();
        AsymmetricCipherKeyPair c = generator("X25519").generateKeyPair();
        Checks.require(Arrays.equals(agree(a, c), agree(c, a)), LIB + " X25519 agreement");
    }

    /** Times Ed25519, X25519, ECDSA P-256 and secp256k1, and BLS12-381. */
    public void run(Bench b) throws Exception {
        byte[] msg = Bench.random(Sizes.SIGNED);
        AsymmetricCipherKeyPairGenerator edGen = generator("Ed25519");
        AsymmetricCipherKeyPair ed = edGen.generateKeyPair();
        Signer edSign = signer(Ed25519Signer::new, ed, true);
        Signer edVerify = signer(Ed25519Signer::new, ed, false);
        byte[] edSig = sign(edSign, msg);
        b.measure(LIB, VERSION, "ed25519-keygen", 0, PURE, () -> edGen.generateKeyPair().hashCode());
        b.measure(LIB, VERSION, "ed25519-sign", Sizes.SIGNED, PURE, () -> sign(edSign, msg)[0]);
        b.measure(LIB, VERSION, "ed25519-verify", Sizes.SIGNED, PURE, () -> verify(edVerify, msg, edSig) ? 1 : 0);
        AsymmetricCipherKeyPair own = generator("X25519").generateKeyPair();
        AsymmetricCipherKeyPair peer = generator("X25519").generateKeyPair();
        b.measure(LIB, VERSION, "x25519", 0, PURE, () -> agree(own, peer)[0]);
        runEcdsa(b, msg);
        AsymmetricCipherKeyPair bls = generator("BLS12-381").generateKeyPair();
        Signer blsSign = signer(BLSSigner::new, bls, true);
        Signer blsVerify = signer(BLSSigner::new, bls, false);
        byte[] blsSig = sign(blsSign, msg);
        String blsNote = "basic scheme, " + blsSig.length + "-byte signature; pure Java";
        b.measure(LIB, VERSION, "bls12381-sign", Sizes.SIGNED, blsNote, () -> sign(blsSign, msg)[0]);
        b.measure(LIB, VERSION, "bls12381-verify", Sizes.SIGNED, blsNote,
                () -> verify(blsVerify, msg, blsSig) ? 1 : 0);
    }

    private void runEcdsa(Bench b, byte[] msg) throws Exception {
        String note = "RFC 6979 nonces; pure Java";
        AsymmetricCipherKeyPair p256 = ecKeys("secp256r1");
        ECDSASigner s = ecdsa();
        s.init(true, p256.getPrivate());
        ECDSASigner v = ecdsa();
        v.init(false, p256.getPublic());
        BigInteger[] rs = s.generateSignature(sha256(msg));
        b.measure(LIB, VERSION, "p256-sign", Sizes.SIGNED, note, () -> s.generateSignature(sha256(msg))[0].intValue());
        b.measure(LIB, VERSION, "p256-verify", Sizes.SIGNED, note,
                () -> v.verifySignature(sha256(msg), rs[0], rs[1]) ? 1 : 0);
        AsymmetricCipherKeyPair k1 = ecKeys("secp256k1");
        ECDSASigner k1Sign = ecdsa();
        k1Sign.init(true, k1.getPrivate());
        byte[] digest = Bench.random(Sizes.KEY);
        b.measure(LIB, VERSION, "secp256k1-sign", Sizes.KEY, note + "; no recovery id",
                () -> k1Sign.generateSignature(digest)[0].intValue());
    }
}
