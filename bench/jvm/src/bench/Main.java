package bench;

import cipherbird.CipherBird;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;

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
            CipherBirdExtended extended = new CipherBirdExtended(cb, cipherbird.version());
            JdkSymmetric jdkSymmetric = new JdkSymmetric();
            JdkAsymmetric jdkAsymmetric = new JdkAsymmetric();
            BouncySymmetric bcSymmetric = new BouncySymmetric();
            BouncyAsymmetric bcAsymmetric = new BouncyAsymmetric();
            BouncyPq bcPq = new BouncyPq();
            List<FlowSuite> flows = List.of(
                    new FlowSuite("cipherbird", cipherbird.version(), CipherBirdStack.NOTES, new CipherBirdStack(cb)),
                    new FlowSuite("jdk + bouncycastle", Runtime.version() + " + " + BouncySymmetric.VERSION,
                            JdkStack.NOTES, new JdkStack()),
                    new FlowSuite(BouncySymmetric.LIB, BouncySymmetric.VERSION, BouncyStack.NOTES, new BouncyStack()));
            cipherbird.check();
            extended.check();
            jdkSymmetric.check();
            jdkAsymmetric.check();
            bcSymmetric.check();
            bcAsymmetric.check();
            bcPq.check();
            byte[] salt = Bench.random(16);
            Checks.require(Arrays.equals(cipherbird.argon2id(salt), BouncySymmetric.argon2id(salt)),
                    "cipherbird and bouncycastle Argon2id agree");
            for (FlowSuite flow : flows) {
                flow.check();
            }
            System.err.println("correctness checks passed");
            cipherbird.run(b);
            extended.run(b);
            jdkSymmetric.run(b);
            jdkAsymmetric.run(b);
            bcSymmetric.run(b);
            bcAsymmetric.run(b);
            bcPq.run(b);
            for (FlowSuite flow : flows) {
                flow.run(b);
            }
            System.err.println("sink " + b.sink());
        }
    }
}
