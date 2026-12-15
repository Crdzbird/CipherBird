package cipherbird;

import java.nio.charset.StandardCharsets;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertThrows;

/** Shared helpers for the tests. */
final class Fixture {
    private Fixture() {}

    static byte[] hex(String s) {
        return HexFormat.of().parseHex(s);
    }

    static String hex(byte[] b) {
        return HexFormat.of().formatHex(b);
    }

    static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    static byte[] repeat(int value, int count) {
        byte[] out = new byte[count];
        java.util.Arrays.fill(out, (byte) value);
        return out;
    }

    /** The status of the CipherBirdException that {@code body} throws. */
    static int statusOf(Runnable body) {
        return assertThrows(CipherBirdException.class, body::run).status();
    }
}
