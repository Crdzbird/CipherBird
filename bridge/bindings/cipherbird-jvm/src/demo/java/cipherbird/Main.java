package cipherbird;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;

/** Smoke test: load the bundled native lib (no path), round-trip, and check the typed errors. */
public final class Main {
    static int pass = 0, fail = 0;
    static void ck(String label, boolean ok) {
        System.out.println("  " + (ok ? "ok" : "FAIL") + " " + label);
        if (ok) pass++; else fail++;
    }

    /** The CipherBirdException {@code r} throws, or null when it returns. */
    static CipherBirdException raised(Runnable r) {
        try { r.run(); return null; } catch (CipherBirdException e) { return e; }
    }

    static boolean ascii(String s) { return s.chars().allMatch(c -> c >= 0x20 && c < 0x7f); }

    static int status(CipherBirdException e) { return e == null ? CipherBirdStatus.OK : e.status(); }

    public static void main(String[] args) throws Exception {
        try (CipherBird c = new CipherBird()) {
            c.init();
            ck("version is MAJOR.MINOR.PATCH", c.version().matches("\\d+\\.\\d+\\.\\d+"));
            ck("abi version names engine major 4", c.abiVersion() >> 16 == 4);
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

            byte[] none = new byte[0];
            byte[] key = c.randomBytes(32);
            var shortKey = raised(() -> c.xchacha20Encrypt(new byte[]{1}, new byte[31], none));
            ck("wrong-length key raises E_ARGUMENT",
               shortKey != null && shortKey.status() == CipherBirdStatus.ARGUMENT
               && shortKey.statusName().equals("CIPHERBIRD_E_ARGUMENT")
               && !shortKey.getMessage().isEmpty() && ascii(shortKey.getMessage()));
            byte[] sealed = c.xchacha20Encrypt("attack at dawn".getBytes(StandardCharsets.UTF_8), key, none);
            sealed[sealed.length - 1] ^= 1;
            var tampered = raised(() -> c.xchacha20Decrypt(sealed, key, none));
            ck("tampered AEAD ciphertext raises E_VERIFY",
               status(tampered) == CipherBirdStatus.VERIFY && tampered.statusName().equals("CIPHERBIRD_E_VERIFY")
               && ascii(tampered.getMessage()));
            byte[] gcm = c.aes256gcmEncrypt(new byte[]{1, 2, 3}, key, new byte[]{9});
            ck("AES-256-GCM under the wrong AAD raises E_VERIFY",
               status(raised(() -> c.aes256gcmDecrypt(gcm, key, new byte[]{8}))) == CipherBirdStatus.VERIFY);
            ck("unknown FEC scheme raises E_ARGUMENT",
               status(raised(() -> c.fecEncode(new byte[]{1, 2}, 99))) == CipherBirdStatus.ARGUMENT);
            ck("missing key file raises a typed error",
               status(raised(() -> c.keyFromFileDeterministic("/nonexistent/cipherbird/key.ppm"))) != CipherBirdStatus.OK);

            byte[] msg = "signed words".getBytes(StandardCharsets.UTF_8);
            var ed = c.ed25519Keygen();
            byte[] sig = c.ed25519Sign(msg, ed.secretKey());
            byte[] bad = sig.clone();
            bad[0] ^= 1;
            ck("Ed25519 verify: a good signature holds", c.ed25519Verify(msg, sig, ed.publicKey()));
            ck("Ed25519 verify: a corrupted signature returns false", !c.ed25519Verify(msg, bad, ed.publicKey()));
            ck("Ed25519 verify: a wrong-length public key returns false", !c.ed25519Verify(msg, sig, new byte[31]));
            ck("Ed25519 sign with a short secret key raises E_ARGUMENT",
               status(raised(() -> c.ed25519Sign(msg, new byte[10]))) == CipherBirdStatus.ARGUMENT);
            var hy = c.hybridSigKeygen();
            byte[] hsig = c.hybridSigSign(msg, hy.secretKey());
            byte[] hbad = hsig.clone();
            hbad[hbad.length - 1] ^= 1;
            ck("hybrid verify: a corrupted signature returns false", !c.hybridSigVerify(msg, hbad, hy.publicKey()));
            ck("hybrid verify: a truncated signature returns false",
               !c.hybridSigVerify(msg, Arrays.copyOf(hsig, 10), hy.publicKey()));

            ck("status names match the C constants",
               CipherBirdStatus.name(CipherBirdStatus.INTERNAL).equals("CIPHERBIRD_E_INTERNAL")
               && CipherBirdStatus.name(99).equals("CIPHERBIRD_E_UNKNOWN") && CipherBirdStatus.LIMIT == 9);
            byte[] env = c.recipe(SecurityProfile.BALANCED).withKey(key).seal(new byte[]{1});
            env[env.length - 1] ^= 1;
            ck("tampered recipe envelope raises E_VERIFY",
               status(raised(() -> c.recipe(SecurityProfile.BALANCED).withKey(key).open(env))) == CipherBirdStatus.VERIFY);
            ck("foreign bytes in a recipe raise E_FORMAT",
               status(raised(() -> c.recipe(SecurityProfile.BALANCED).withKey(key).open(new byte[64])))
                   == CipherBirdStatus.FORMAT);

            int[] seen = new int[1];
            Thread worker = new Thread(() -> {
                try (CipherBird own = new CipherBird()) {
                    seen[0] = status(raised(() -> own.xchacha20Decrypt(sealed, key, none)));
                }
            });
            worker.start();
            worker.join();
            ck("errors on another thread carry their own status", seen[0] == CipherBirdStatus.VERIFY);
        }
        System.out.println("\ncipherbird JVM smoke: " + (fail == 0 ? "OK" : "FAILED")
                + " (" + pass + " passed, " + fail + " failed)");
        System.exit(fail == 0 ? 0 : 1);
    }
}
