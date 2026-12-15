package cipherbird;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import static cipherbird.Fixture.repeat;
import static cipherbird.Fixture.statusOf;
import static cipherbird.Fixture.utf8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SymmetricTest {
    private static final CipherBird CB = new CipherBird();
    private static final byte[] KEY = repeat(0x42, 32);
    private static final byte[] MSG = utf8("attack at dawn");

    @AfterAll
    static void close() {
        CB.close();
    }

    @Test
    void xchachaRoundTripsAndRefusesTampering() {
        byte[] box = CB.xchacha20Encrypt(MSG, KEY);
        assertEquals(24 + MSG.length + 16, box.length);
        assertArrayEquals(MSG, CB.xchacha20Decrypt(box, KEY));
        byte[] withAad = CB.xchacha20Encrypt(MSG, KEY, utf8("header"));
        assertArrayEquals(MSG, CB.xchacha20Decrypt(withAad, KEY, utf8("header")));
        assertEquals(CipherBirdStatus.VERIFY, statusOf(() -> CB.xchacha20Decrypt(withAad, KEY, utf8("other"))));
        box[box.length - 1] ^= 1;
        assertEquals(CipherBirdStatus.VERIFY, statusOf(() -> CB.xchacha20Decrypt(box, KEY)));
        assertEquals(CipherBirdStatus.ARGUMENT, statusOf(() -> CB.xchacha20Encrypt(MSG, new byte[31])));
    }

    @Test
    void aesGcmRoundTripsWhereTheCpuHasAes() {
        Assumptions.assumeTrue(CB.aes256gcmAvailable());
        byte[] box = CB.aes256gcmEncrypt(MSG, KEY, utf8("aad"));
        assertArrayEquals(MSG, CB.aes256gcmDecrypt(box, KEY, utf8("aad")));
        assertArrayEquals(MSG, CB.aes256gcmDecrypt(CB.aes256gcmEncrypt(MSG, KEY), KEY));
        assertEquals(CipherBirdStatus.VERIFY, statusOf(() -> CB.aes256gcmDecrypt(box, repeat(1, 32), utf8("aad"))));
    }

    @Test
    void committingAndMolecularRoundTrip() {
        byte[] aad = utf8("ctx");
        assertArrayEquals(MSG, CB.committingDecrypt(CB.committingEncrypt(MSG, KEY, aad), KEY, aad));
        byte[] env = CB.molecularSealWithKey(MSG, KEY, aad);
        assertArrayEquals(MSG, CB.molecularOpenWithKey(env, KEY, aad));
        assertEquals(CipherBirdStatus.VERIFY, statusOf(() -> CB.molecularOpenWithKey(env, repeat(1, 32), aad)));
    }

    @Test
    void argon2idHashesVerifiesAndDerives() {
        String phc = CB.argon2idHashStr("correct horse", 1, 8L << 20);
        assertTrue(phc.startsWith("$argon2id$v=19$"));
        assertTrue(CB.argon2idVerifyStr("correct horse", phc));
        assertFalse(CB.argon2idVerifyStr("wrong horse", phc));
        byte[] salt = repeat(9, 16);
        byte[] k1 = CB.argon2idDerive("pw", salt, 32, 1, 8L << 20);
        assertArrayEquals(k1, CB.argon2idDerive(utf8("pw"), salt, 32, 1, 8L << 20));
        assertEquals(32, k1.length);
        assertThrows(IllegalArgumentException.class, () -> CB.argon2idHashStr("a\u0000b", 1, 8L << 20));
        assertEquals(CipherBirdStatus.FAILED, statusOf(() -> CB.argon2idHashStr("pw", 0, 8L << 20)));
    }

    @Test
    void fecCorrectsAFlippedBit() {
        byte[] data = utf8("forward error correction");
        byte[] coded = CB.fecEncode(data, FecScheme.REPETITION3);
        coded[3] ^= 1;
        assertArrayEquals(data, CB.fecDecode(coded, FecScheme.REPETITION3, data.length));
    }
}
