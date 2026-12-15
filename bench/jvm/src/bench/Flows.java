package bench;

import java.util.concurrent.atomic.AtomicReference;

/**
 * The flow-* operations of bench/README.md, written once over a FlowStack, so
 * each library does the same work in the same order. Every method returns a
 * byte of its result for the sink.
 */
public final class Flows {
    /** The threads of flow-parallel-api. */
    public static final int THREADS = 8;

    /** The bytes {@link FlowStack#seal} adds: a 12-byte nonce and a 16-byte tag. */
    public static final int OVERHEAD = 28;

    private static final int CHUNK = 65536;
    private static final int SEALED_CHUNK = CHUNK + OVERHEAD;
    private static final int NODE = 64;
    private static final int DIGEST = 32;

    private Flows() {
    }

    /** Derives a key from a password and encrypts the file; derives it again and decrypts. */
    public static long passwordFile(FlowStack s, byte[] password, byte[] salt, byte[] file) throws Exception {
        byte[] sealed = s.seal(s.derive(password, salt), file);
        byte[] back = s.open(s.derive(password, salt), sealed);
        Checks.require(back.length == file.length, "flow-password-file");
        return back[0];
    }

    /** Encrypts and signs a message; verifies and decrypts it. */
    public static long signedMessage(FlowStack s, byte[] key, byte[] msg) throws Exception {
        byte[] sealed = s.seal(key, msg);
        byte[] sig = s.sign(sealed);
        Checks.require(s.verify(sealed, sig), "flow-signed-message verifies");
        byte[] back = s.open(key, sealed);
        Checks.require(back.length == msg.length, "flow-signed-message opens");
        return back[0];
    }

    /** The same message under a fresh key from a hybrid post-quantum KEM. */
    public static long pqMessage(FlowStack s, byte[] msg) throws Exception {
        FlowStack.Encapsulated sent = s.encaps();
        byte[] sealed = s.seal(sent.key(), msg);
        byte[] sig = s.sign(sealed);
        Checks.require(s.verify(sealed, sig), "flow-pq-message verifies");
        byte[] back = s.open(s.decaps(sent.ciphertext()), sealed);
        Checks.require(back.length == msg.length, "flow-pq-message opens");
        return back[0];
    }

    /** Signs a token and verifies it. */
    public static long tokenEs256(FlowStack s, byte[] token) throws Exception {
        byte[] sig = s.signP256(token);
        Checks.require(s.verifyP256(token, sig), "flow-token-es256");
        return sig[0];
    }

    /** Encrypts in chunks, hashes and signs the result; then checks and restores it. */
    public static byte[] encryptedBackup(FlowStack s, byte[] key, byte[] data) throws Exception {
        int chunks = data.length / CHUNK;
        byte[] archive = new byte[chunks * SEALED_CHUNK];
        for (int i = 0; i < chunks; i++) {
            byte[] sealed = s.seal(key, data, i * CHUNK, CHUNK);
            Checks.require(sealed.length == SEALED_CHUNK, "flow-encrypted-backup seals");
            System.arraycopy(sealed, 0, archive, i * SEALED_CHUNK, SEALED_CHUNK);
        }
        byte[] sig = s.sign(s.sha256(archive));
        Checks.require(s.verify(s.sha256(archive), sig), "flow-encrypted-backup verifies");
        byte[] restored = new byte[data.length];
        for (int i = 0; i < chunks; i++) {
            byte[] opened = s.open(key, archive, i * SEALED_CHUNK, SEALED_CHUNK);
            Checks.require(opened.length == CHUNK, "flow-encrypted-backup opens");
            System.arraycopy(opened, 0, restored, i * CHUNK, CHUNK);
        }
        return restored;
    }

    /** The root of a binary SHA-256 tree over 64-byte leaves. */
    public static byte[] merkleRoot(FlowStack s, byte[] leaves) throws Exception {
        byte[] level = leaves;
        while (level.length > DIGEST) {
            byte[] next = new byte[level.length / 2];
            for (int i = 0; i < level.length; i += NODE) {
                System.arraycopy(s.sha256(level, i, NODE), 0, next, i / 2, DIGEST);
            }
            level = next;
        }
        return level;
    }

    /** One API request: decrypts it, hashes it, encrypts and signs the answer. */
    private static long request(FlowStack s, byte[] key, byte[] request) throws Exception {
        byte[] body = s.open(key, request);
        byte[] digest = s.sha256(body);
        byte[] sig = s.sign(s.seal(key, body));
        return digest[0] ^ sig[0];
    }

    /** {@code n} requests shared by {@link #THREADS} platform threads; an error in any of them is thrown here. */
    public static long parallelApi(FlowStack s, byte[] key, byte[] request, long n) throws Exception {
        Thread[] threads = new Thread[THREADS];
        long[] sinks = new long[THREADS];
        AtomicReference<Exception> failure = new AtomicReference<>();
        for (int t = 0; t < THREADS; t++) {
            int id = t;
            long mine = n / THREADS + (t < n % THREADS ? 1 : 0);
            threads[t] = Thread.ofPlatform().start(() -> {
                try {
                    long sum = 0;
                    for (long i = 0; i < mine; i++) {
                        sum += request(s, key, request);
                    }
                    sinks[id] = sum;
                } catch (Exception e) {
                    failure.compareAndSet(null, e);
                }
            });
        }
        long sum = 0;
        for (int t = 0; t < THREADS; t++) {
            threads[t].join();
            sum += sinks[t];
        }
        if (failure.get() != null) {
            throw failure.get();
        }
        return sum;
    }
}
