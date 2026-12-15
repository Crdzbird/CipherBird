package cipherbird;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static cipherbird.Fixture.hex;
import static cipherbird.Fixture.statusOf;
import static cipherbird.Fixture.utf8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AsymmetricTest {
    private static final CipherBird CB = new CipherBird();
    private static final byte[] MSG = utf8("signed words");

    @AfterAll
    static void close() {
        CB.close();
    }

    @Test
    void x25519PartiesAgree() {
        try (CipherBird.KeyPair alice = CB.x25519Keygen(); CipherBird.KeyPair bob = CB.x25519Keygen()) {
            byte[] ab = CB.x25519SharedSecret(alice.secretKey(), bob.publicKey());
            assertArrayEquals(ab, CB.x25519SharedSecret(bob.secretKey(), alice.publicKey()));
            assertEquals(32, ab.length);
        }
    }

    @Test
    void x25519MatchesRfc7748Section6() {
        byte[] alice = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        byte[] bob = hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        byte[] alicePublic = hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        byte[] bobPublic = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        String shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
        assertEquals(shared, hex(CB.x25519SharedSecret(alice, bobPublic)));
        assertEquals(shared, hex(CB.x25519SharedSecret(bob, alicePublic)));
    }

    @Test
    void ed25519MatchesRfc8032Test1() {
        CipherBird.KeyPair kp = CB.ed25519KeygenFromSeed(
                hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"));
        assertEquals("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", hex(kp.publicKey()));
        byte[] sig = CB.ed25519Sign(new byte[0], kp.secretKey());
        assertEquals("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701"
                + "cf9b46bd25bf5f0595bbe24655141438e7a100b", hex(sig));
        assertTrue(CB.ed25519Verify(new byte[0], sig, kp.publicKey()));
        assertFalse(CB.ed25519Verify(MSG, sig, kp.publicKey()));
        assertFalse(CB.ed25519Verify(new byte[0], sig, new byte[31]));
        assertEquals(CipherBirdStatus.ARGUMENT, statusOf(() -> CB.ed25519Sign(MSG, new byte[10])));
    }

    @Test
    void closingAKeyPairWipesTheSecretKey() {
        CipherBird.KeyPair kp = CB.ed25519Keygen();
        byte[] publicKey = kp.publicKey().clone();
        kp.close();
        assertArrayEquals(new byte[64], kp.secretKey());
        assertArrayEquals(publicKey, kp.publicKey());
    }

    @Test
    void p256SignsAndVerifiesWhereTheEngineHasIt() {
        Assumptions.assumeTrue(CB.p256Available());
        try (CipherBird.KeyPair kp = CB.p256GenerateKey()) {
            assertArrayEquals(kp.publicKey(), CB.p256PublicKey(kp.secretKey()));
            byte[] sig = CB.p256Sign(kp.secretKey(), MSG);
            assertEquals(64, sig.length);
            assertTrue(CB.p256Verify(kp.publicKey(), MSG, sig));
            assertFalse(CB.p256Verify(kp.publicKey(), utf8("other"), sig));
        }
    }

    @Test
    void secp256k1SignsVerifiesAndRecovers() {
        Assumptions.assumeTrue(CB.has(EngineFeature.SECP256K1));
        try (CipherBird.KeyPair kp = CB.secp256k1Keygen()) {
            byte[] digest = CB.sha256(MSG);
            byte[] sig = CB.secp256k1Sign(digest, kp.secretKey());
            assertEquals(65, sig.length);
            assertTrue(CB.secp256k1Verify(digest, Arrays.copyOf(sig, 64), kp.publicKey()));
            assertTrue(CB.secp256k1Verify(digest, Arrays.copyOf(sig, 64), CB.secp256k1Pubkey(kp.secretKey(), true)));
            assertArrayEquals(kp.publicKey(), CB.secp256k1Recover(digest, sig));
            assertEquals(33, CB.secp256k1Pubkey(kp.secretKey(), true).length);
            assertThrows(IllegalArgumentException.class, () -> CB.secp256k1Sign(new byte[31], kp.secretKey()));
        }
    }

    @Test
    void blsSignsAndVerifies() {
        Assumptions.assumeTrue(CB.has(EngineFeature.BLS));
        try (CipherBird.KeyPair kp = CB.blsKeygenFromIkm(new byte[32])) {
            byte[] sig = CB.blsSign(MSG, kp.secretKey());
            assertEquals(96, sig.length);
            assertTrue(CB.blsVerify(MSG, sig, kp.publicKey()));
            assertFalse(CB.blsVerify(utf8("other"), sig, kp.publicKey()));
            assertArrayEquals(kp.publicKey(), CB.blsKeygenFromIkm(new byte[32]).publicKey());
        }
    }
}
