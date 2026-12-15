package cipherbird;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Each snippet of README.md, verbatim between the setup and the assertions. */
class ReadmeSnippetsTest {
    private static final byte[] PLAINTEXT = "the plaintext".getBytes(StandardCharsets.UTF_8);

    @Test
    void hashAndMac() {
        try (CipherBird cb = new CipherBird()) {
            byte[] data = "hello".getBytes(StandardCharsets.UTF_8);
            byte[] sha256 = cb.sha256(data);
            byte[] sha512 = cb.sha512(data);
            byte[] blake2b = cb.blake2b(data);
            byte[] blake3 = cb.blake3(data);

            byte[] macKey = cb.randomBytes(32);
            byte[] mac = cb.hmacSha256(data, macKey);
            boolean authentic = cb.hmacSha256Verify(data, mac, macKey);

            assertEquals(32, sha256.length);
            assertEquals(64, sha512.length);
            assertEquals(64, blake2b.length);
            assertEquals(32, blake3.length);
            assertTrue(authentic);
        }
    }

    @Test
    void aead() {
        try (CipherBird cb = new CipherBird()) {
            byte[] plaintext = PLAINTEXT;
            byte[] key = cb.randomBytes(32);
            byte[] header = "invoice 42".getBytes(StandardCharsets.UTF_8);
            byte[] sealed = cb.xchacha20Encrypt(plaintext, key, header);
            byte[] opened = cb.xchacha20Decrypt(sealed, key, header);

            assertArrayEquals(plaintext, opened);
        }
    }

    @Test
    void signAndVerify() {
        try (CipherBird cb = new CipherBird()) {
            byte[] document = PLAINTEXT;
            boolean checked;
            try (CipherBird.KeyPair signer = cb.ed25519Keygen()) {
                byte[] signature = cb.ed25519Sign(document, signer.secretKey());
                boolean valid = cb.ed25519Verify(document, signature, signer.publicKey());
                checked = valid;
            }
            assertTrue(checked);
        }
    }

    @Test
    void passwords() {
        try (CipherBird cb = new CipherBird()) {
            String stored = cb.argon2idHashStr("correct horse battery staple", 2, 64L * 1024 * 1024);
            boolean ok = cb.argon2idVerifyStr("correct horse battery staple", stored);

            byte[] salt = cb.randomBytes(16);
            byte[] fileKey = cb.argon2idDerive("correct horse battery staple", salt, 32, 3, 256L * 1024 * 1024);

            assertTrue(ok);
            assertEquals(32, fileKey.length);
        }
    }

    @Test
    void keyExchange() {
        try (CipherBird cb = new CipherBird()) {
            try (CipherBird.KeyPair alice = cb.x25519Keygen(); CipherBird.KeyPair bob = cb.x25519Keygen()) {
                byte[] shared = cb.x25519SharedSecret(alice.secretKey(), bob.publicKey());
                byte[] sessionKey = cb.hkdfDerive(shared, new byte[0], "chat v1".getBytes(StandardCharsets.UTF_8), 32);

                assertArrayEquals(shared, cb.x25519SharedSecret(bob.secretKey(), alice.publicKey()));
                assertEquals(32, sessionKey.length);
            }
        }
    }

    @Test
    void postQuantumAndHybrid() {
        try (CipherBird cb = new CipherBird()) {
            byte[] document = PLAINTEXT;
            try (CipherBird.KeyPair recipient = cb.hybridKemKeygen();
                 CipherBird.Encaps sent = cb.hybridKemEncapsulate(recipient.publicKey())) {
                byte[] received = cb.hybridKemDecapsulate(sent.ciphertext(), recipient.secretKey());

                assertArrayEquals(sent.sharedSecret(), received);
            }

            try (CipherBird.KeyPair signer = cb.hybridSigKeygen()) {
                byte[] signature = cb.hybridSigSign(document, signer.secretKey());
                boolean valid = cb.hybridSigVerify(document, signature, signer.publicKey());

                assertTrue(valid);
            }
        }
    }

    @Test
    void recipe() {
        try (CipherBird cb = new CipherBird()) {
            byte[] plaintext = PLAINTEXT;
            try (CipherBird.KeyPair author = cb.ed25519Keygen()) {
                Recipe recipe = cb.recipe(SecurityProfile.HIGH)
                        .withPassphrase("correct horse battery staple")
                        .signedBy(author.secretKey(), SignatureAlgorithm.ED25519)
                        .verifiedBy(author.publicKey());
                byte[] envelope = recipe.seal(plaintext);
                byte[] back = recipe.open(envelope);

                assertArrayEquals(plaintext, back);
            }
        }
    }

    @Test
    void errors() {
        try (CipherBird cb = new CipherBird()) {
            byte[] key = cb.randomBytes(32);
            byte[] tampered = cb.xchacha20Encrypt(PLAINTEXT, key);
            tampered[0] ^= 1;
            int seen = CipherBirdStatus.OK;
            try {
                cb.xchacha20Decrypt(tampered, key);
            } catch (CipherBirdException e) {
                if (e.status() == CipherBirdStatus.VERIFY) {
                    System.out.println("rejected: " + e.statusName());
                }
                seen = e.status();
            }
            assertEquals(CipherBirdStatus.VERIFY, seen);
        }
    }
}
