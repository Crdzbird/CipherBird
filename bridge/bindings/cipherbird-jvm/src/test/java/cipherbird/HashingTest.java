package cipherbird;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;

import static cipherbird.Fixture.hex;
import static cipherbird.Fixture.repeat;
import static cipherbird.Fixture.statusOf;
import static cipherbird.Fixture.utf8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HashingTest {
    private static final CipherBird CB = new CipherBird();

    @AfterAll
    static void close() {
        CB.close();
    }

    @Test
    void sha2MatchesFips180Vectors() {
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", hex(CB.sha256(utf8("abc"))));
        assertEquals("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                + "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f", hex(CB.sha512(utf8("abc"))));
    }

    @Test
    void blake2bMatchesRfc7693Vector() {
        assertEquals("ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1"
                + "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923", hex(CB.blake2b(utf8("abc"))));
        assertEquals(20, CB.blake2bKeyed(utf8("abc"), new byte[0], 20).length);
        assertFalse(java.util.Arrays.equals(CB.blake2b(utf8("abc")), CB.blake2b(utf8("abc"), repeat(7, 32))));
        assertEquals(CipherBirdStatus.ARGUMENT, statusOf(() -> CB.blake2bKeyed(utf8("abc"), new byte[0], 65)));
    }

    @Test
    void blake3MatchesOfficialVectorAndModesDiffer() {
        assertEquals("af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262", hex(CB.blake3(new byte[0])));
        assertEquals(64, CB.blake3(utf8("abc"), 64).length);
        assertArrayEquals(CB.blake3(utf8("abc")), java.util.Arrays.copyOf(CB.blake3(utf8("abc"), 64), 32));
        byte[] key = repeat(1, 32);
        assertFalse(java.util.Arrays.equals(CB.blake3(utf8("abc")), CB.blake3Keyed(utf8("abc"), key)));
        assertArrayEquals(CB.blake3DeriveKey("app v1 key", key), CB.blake3DeriveKey("app v1 key", key));
        assertEquals(CipherBirdStatus.ARGUMENT, statusOf(() -> CB.blake3Keyed(utf8("abc"), new byte[31])));
        assertEquals(CipherBirdStatus.ARGUMENT, statusOf(() -> CB.blake3(utf8("abc"), 0)));
        assertThrows(IllegalArgumentException.class, () -> CB.blake3DeriveKey("a\u0000b", key));
    }

    @Test
    void hmacMatchesRfc4231Case6() {
        byte[] key = repeat(0xaa, 131);
        byte[] msg = utf8("Test Using Larger Than Block-Size Key - Hash Key First");
        byte[] mac256 = CB.hmacSha256(msg, key);
        byte[] mac512 = CB.hmacSha512(msg, key);
        assertEquals("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54", hex(mac256));
        assertEquals("80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352"
                + "6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598", hex(mac512));
        assertTrue(CB.hmacSha256Verify(msg, mac256, key));
        assertTrue(CB.hmacSha512Verify(msg, mac512, key));
        mac256[0] ^= 1;
        assertFalse(CB.hmacSha256Verify(msg, mac256, key));
        assertEquals(CipherBirdStatus.FORMAT, statusOf(() -> CB.hmacSha256(msg, new byte[16])));
    }

    @Test
    void hkdfMatchesRfc5869Case1() {
        byte[] okm = CB.hkdfDerive(repeat(0x0b, 22), hex("000102030405060708090a0b0c"),
                hex("f0f1f2f3f4f5f6f7f8f9"), 42);
        assertEquals("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", hex(okm));
    }

    @Test
    void secureEqualComparesContentsAndLength() {
        assertTrue(CB.secureEqual(utf8("same"), utf8("same")));
        assertFalse(CB.secureEqual(utf8("same"), utf8("Same")));
        assertFalse(CB.secureEqual(utf8("same"), utf8("same!")));
    }
}
