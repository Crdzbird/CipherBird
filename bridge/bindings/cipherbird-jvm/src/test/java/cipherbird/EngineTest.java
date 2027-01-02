package cipherbird;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static cipherbird.Fixture.statusOf;
import static cipherbird.Fixture.utf8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EngineTest {
    @Test
    void reportsVersionAbiAndFeatures() {
        try (CipherBird cb = new CipherBird()) {
            assertTrue(cb.version().matches("\\d+\\.\\d+\\.\\d+"));
            assertEquals(4, cb.abiVersion() >> 16);
            assertTrue(cb.has(EngineFeature.CLASSIC));
            assertFalse(cb.has(EngineFeature.TEST_HOOKS));
            assertEquals(cb.features().contains(EngineFeature.POST_QUANTUM), cb.has(EngineFeature.POST_QUANTUM));
        }
    }

    @Test
    void randomBytesHasTheLengthAskedFor() {
        try (CipherBird cb = new CipherBird()) {
            assertEquals(0, cb.randomBytes(0).length);
            assertEquals(48, cb.randomBytes(48).length);
            assertEquals(CipherBirdStatus.ARGUMENT, statusOf(() -> cb.randomBytes(-1)));
        }
    }

    @Test
    void trueRandomBytesComeFromMeasuredNoise() {
        try (CipherBird cb = new CipherBird()) {
            assertEquals(CipherBirdStatus.ARGUMENT, statusOf(() -> cb.trueRandomBytes(0)));
            assertEquals(CipherBirdStatus.ARGUMENT, statusOf(() -> cb.trueRandomBytes(65537)));
            if (!cb.trueRandomAvailable()) {
                assertEquals(CipherBirdStatus.UNAVAILABLE, statusOf(() -> cb.trueRandomBytes(32)));
                return;
            }
            byte[] a;
            byte[] b;
            try {
                a = cb.trueRandomBytes(32);
                b = cb.trueRandomBytes(32);
            } catch (CipherBirdException quiet) {
                assertEquals(CipherBirdStatus.FAILED, quiet.status());
                return;
            }
            assertEquals(32, a.length);
            assertEquals(false, java.util.Arrays.equals(a, b));
        }
    }

    @Test
    void exceptionsCarryStatusNameAndAsciiMessage() {
        try (CipherBird cb = new CipherBird()) {
            CipherBirdException e = assertThrows(CipherBirdException.class,
                    () -> cb.xchacha20Encrypt(new byte[1], new byte[31]));
            assertEquals(CipherBirdStatus.ARGUMENT, e.status());
            assertEquals("CIPHERBIRD_E_ARGUMENT", e.statusName());
            assertTrue(e.getMessage().chars().allMatch(c -> c >= 0x20 && c < 0x7f));
            assertEquals("CIPHERBIRD_E_UNKNOWN", CipherBirdStatus.name(99));
        }
    }

    @Test
    void oneInstanceServesManyThreads() throws Exception {
        try (CipherBird cb = new CipherBird()) {
            byte[] key = cb.randomBytes(32);
            ExecutorService pool = Executors.newFixedThreadPool(8);
            try {
                List<Future<Boolean>> results = new ArrayList<>();
                for (int i = 0; i < 64; i++) {
                    byte[] msg = utf8("message " + i);
                    results.add(pool.submit(() -> {
                        byte[] box = cb.xchacha20Encrypt(msg, key);
                        box[0] ^= 1;
                        int status = statusOf(() -> cb.xchacha20Decrypt(box, key));
                        box[0] ^= 1;
                        return status == CipherBirdStatus.VERIFY
                                && java.util.Arrays.equals(msg, cb.xchacha20Decrypt(box, key));
                    }));
                }
                for (Future<Boolean> r : results) assertTrue(r.get());
            } finally {
                pool.shutdown();
            }
        }
    }

    @Test
    void aClosedInstanceRefusesCalls() {
        CipherBird cb = new CipherBird();
        byte[] digest = cb.sha256(new byte[0]);
        cb.close();
        assertThrows(IllegalStateException.class, () -> cb.sha256(new byte[0]));
        try (CipherBird again = new CipherBird()) {
            assertArrayEquals(digest, again.sha256(new byte[0]));
        }
    }
}
