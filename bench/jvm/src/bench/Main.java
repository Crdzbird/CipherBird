package bench;

import cipherbird.CipherBird;
import java.nio.file.Path;
import java.util.Arrays;

/**
 * The JVM harness: checks every library, then times CipherBird, the JDK's
 * providers and Bouncy Castle. Arguments: quick|full, the output path and the
 * CipherBird binding version.
 */
public final class Main {
    private Main() {
    }

    /** Runs the harness. */
    public static void main(String[] args) throws Exception {
        boolean quick = args[0].equals("quick");
        try (CipherBird cb = new CipherBird(); Bench b = new Bench(quick, Path.of(args[1]))) {
            CipherBirdSuite cipherbird = new CipherBirdSuite(cb, args[2]);
            JdkSymmetric jdkSymmetric = new JdkSymmetric();
            JdkAsymmetric jdkAsymmetric = new JdkAsymmetric();
            BouncySymmetric bcSymmetric = new BouncySymmetric();
            BouncyAsymmetric bcAsymmetric = new BouncyAsymmetric();
            BouncyPq bcPq = new BouncyPq();
            cipherbird.check();
            jdkSymmetric.check();
            jdkAsymmetric.check();
            bcSymmetric.check();
            bcAsymmetric.check();
            bcPq.check();
            byte[] salt = Bench.random(16);
            Checks.require(Arrays.equals(cipherbird.argon2id(salt), BouncySymmetric.argon2id(salt)),
                    "cipherbird and bouncycastle Argon2id agree");
            System.err.println("correctness checks passed");
            cipherbird.run(b);
            jdkSymmetric.run(b);
            jdkAsymmetric.run(b);
            bcSymmetric.run(b);
            bcAsymmetric.run(b);
            bcPq.run(b);
            System.err.println("sink " + b.sink());
        }
    }
}
