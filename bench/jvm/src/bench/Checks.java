package bench;

import java.nio.charset.StandardCharsets;
import java.util.HexFormat;

/** The correctness checks every library passes before anything is timed. */
public final class Checks {
    /** SHA-256 of "abc" (FIPS 180-2, appendix B.1). */
    public static final String SHA256_ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    /** BLAKE3 of "abc" with a 32-byte output (the BLAKE3 reference test vectors). */
    public static final String BLAKE3_ABC = "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85";

    /** BLAKE2b of "abc" with a 32-byte output (RFC 7693 parameters, unkeyed). */
    public static final String BLAKE2B256_ABC = "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319";

    /** The input whose SHA-256 is {@link #SHA256_ABC}. */
    public static final byte[] ABC = "abc".getBytes(StandardCharsets.US_ASCII);

    /** The ASCII passphrase every Argon2id run derives from. */
    public static final String PASSWORD = "correct horse battery staple";

    private Checks() {
    }

    /** Aborts the run with {@code what} unless {@code ok}. */
    public static void require(boolean ok, String what) {
        if (!ok) {
            throw new IllegalStateException("correctness check failed: " + what);
        }
    }

    /** Aborts unless {@code digest} is {@code expected}, a known answer for "abc". */
    public static void blake(String name, byte[] digest, String expected, String lib) {
        require(HexFormat.of().formatHex(digest).equals(expected), lib + " " + name + "(\"abc\")");
    }

    /** Aborts unless {@code digest} is the SHA-256 of "abc". */
    public static void sha256Abc(byte[] digest, String lib) {
        require(HexFormat.of().formatHex(digest).equals(SHA256_ABC), lib + " SHA-256(\"abc\")");
    }
}
