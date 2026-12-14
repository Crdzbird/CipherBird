package cipherbird;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;

/** Smoke test: load the bundled native lib (no path) and round-trip. */
public final class Main {
    static int pass = 0, fail = 0;
    static void ck(String label, boolean ok) {
        System.out.println("  " + (ok ? "ok" : "FAIL") + " " + label);
        if (ok) pass++; else fail++;
    }

    public static void main(String[] args) {
        try (CipherBird c = new CipherBird()) {
            c.init();
            ck("version is MAJOR.MINOR.PATCH", c.version().matches("\\d+\\.\\d+\\.\\d+"));
            ck("abi version names engine major 3", c.abiVersion() >> 16 == 3);
            ck("engine reports the classic and post-quantum families",
               c.has(EngineFeature.CLASSIC) && c.has(EngineFeature.POST_QUANTUM));
            ck("shipped engine has no test hooks", !c.has(EngineFeature.TEST_HOOKS));

            String sha = HexFormat.of().formatHex(c.sha256("abc".getBytes(StandardCharsets.US_ASCII)));
            ck("SHA-256(\"abc\") KAT",
               sha.equals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));

            var kp = c.hybridKemKeygen();
            var enc = c.hybridKemEncapsulate(kp.publicKey());
            byte[] dec = c.hybridKemDecapsulate(enc.ciphertext(), kp.secretKey());
            ck("Hybrid X25519+ML-KEM-768 round-trip",
               Arrays.equals(enc.sharedSecret(), dec) && enc.sharedSecret().length == 32);
        }
        System.out.println("\ncipherbird JVM smoke: " + (fail == 0 ? "OK" : "FAILED")
                + " (" + pass + " passed, " + fail + " failed)");
        System.exit(fail == 0 ? 0 : 1);
    }
}
