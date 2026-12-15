package cipherbird;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import static cipherbird.Fixture.statusOf;
import static cipherbird.Fixture.utf8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PostQuantumTest {
    private static final CipherBird CB = new CipherBird();
    private static final byte[] MSG = utf8("post-quantum");

    @AfterAll
    static void close() {
        CB.close();
    }

    @ParameterizedTest
    @EnumSource(MlKemLevel.class)
    void mlKemRoundTripsAtEveryLevel(MlKemLevel level) {
        try (CipherBird.KeyPair kp = CB.mlKemKeygen(level); CipherBird.Encaps e = CB.mlKemEncapsulate(kp.publicKey(), level)) {
            assertEquals(32, e.sharedSecret().length);
            assertArrayEquals(e.sharedSecret(), CB.mlKemDecapsulate(e.ciphertext(), kp.secretKey(), level));
        }
    }

    @ParameterizedTest
    @EnumSource(MlDsaLevel.class)
    void mlDsaSignsAndVerifiesAtEveryLevel(MlDsaLevel level) {
        try (CipherBird.KeyPair kp = CB.mlDsaKeygen(level)) {
            byte[] sig = CB.mlDsaSign(MSG, kp.secretKey(), level);
            assertTrue(CB.mlDsaVerify(MSG, sig, kp.publicKey(), level));
            assertFalse(CB.mlDsaVerify(utf8("other"), sig, kp.publicKey(), level));
        }
    }

    @Test
    void defaultLevelsAre768And65() {
        CipherBird.KeyPair kem = CB.mlKemKeygen();
        assertEquals(1184, kem.publicKey().length);
        CipherBird.KeyPair dsa = CB.mlDsaKeygen();
        assertEquals(1952, dsa.publicKey().length);
        assertTrue(CB.mlDsaVerify(MSG, CB.mlDsaSign(MSG, dsa.secretKey()), dsa.publicKey()));
        CipherBird.Encaps e = CB.mlKemEncapsulate(kem.publicKey());
        assertArrayEquals(e.sharedSecret(), CB.mlKemDecapsulate(e.ciphertext(), kem.secretKey()));
        assertEquals(CipherBirdStatus.ARGUMENT, statusOf(() -> CB.mlKemEncapsulate(new byte[10])));
    }

    @Test
    void hybridKemAndSignatureHoldTogether() {
        CipherBird.KeyPair kem = CB.hybridKemKeygen();
        CipherBird.Encaps e = CB.hybridKemEncapsulate(kem.publicKey());
        assertArrayEquals(e.sharedSecret(), CB.hybridKemDecapsulate(e.ciphertext(), kem.secretKey()));
        e.close();
        assertArrayEquals(new byte[32], e.sharedSecret());

        CipherBird.KeyPair sig = CB.hybridSigKeygen();
        byte[] s = CB.hybridSigSign(MSG, sig.secretKey());
        assertTrue(CB.hybridSigVerify(MSG, s, sig.publicKey()));
        s[s.length - 1] ^= 1;
        assertFalse(CB.hybridSigVerify(MSG, s, sig.publicKey()));
    }

    @Test
    void profilesNameTheirParameterSets() {
        assertEquals(MlKemLevel.ML_KEM_1024, SecurityProfile.MAXIMUM.mlKemLevel());
        assertEquals(MlDsaLevel.ML_DSA_65, SecurityProfile.BALANCED.mlDsaLevel());
    }
}
