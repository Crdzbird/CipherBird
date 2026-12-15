package bench;

import java.util.Arrays;
import java.util.HexFormat;

/** Checks one FlowStack, then times every flow-* operation it can run. */
public final class FlowSuite {
    private static final int BACKUP = 16 * Sizes.MIB;
    private static final int TOKEN = 256;
    private static final int LEAVES = 1024 * 64;
    private static final int WARMUP_REQUESTS = 32 * Flows.THREADS;

    /** The tree root of 1024 leaves of 64 zero bytes (bench/README.md). */
    private static final String MERKLE_ZERO_ROOT = "6cf04127db05441cd833107a52be852868890e4317e6a02ab47683aa75964220";

    private final String lib;
    private final String version;
    private final String notes;
    private final FlowStack stack;

    /** The flows of {@code stack}, recorded under {@code lib}. */
    public FlowSuite(String lib, String version, String notes, FlowStack stack) {
        this.lib = lib;
        this.version = version;
        this.notes = notes;
        this.stack = stack;
    }

    /** Aborts unless every part of the stack gives a correct answer and refuses altered input. */
    public void check() throws Exception {
        byte[] key = Bench.random(32);
        byte[] msg = Bench.random(Sizes.KIB);
        byte[] sealed = stack.seal(key, msg);
        Checks.require(sealed.length == msg.length + Flows.OVERHEAD, lib + " flow sealed size");
        Checks.require(Arrays.equals(stack.open(key, sealed), msg), lib + " flow seal and open");
        Checks.require(!Arrays.equals(stack.seal(key, msg), sealed), lib + " flow nonce is fresh");
        Checks.require(refuses(key, altered(sealed)), lib + " flow open refuses an altered message");
        byte[] sig = stack.sign(msg);
        Checks.require(stack.verify(msg, sig) && !stack.verify(altered(msg), sig), lib + " flow sign and verify");
        FlowStack.Encapsulated sent = stack.encaps();
        Checks.require(sent.key().length == 32 && Arrays.equals(stack.decaps(sent.ciphertext()), sent.key()),
                lib + " flow KEM sides agree");
        byte[] password = Bench.random(32);
        byte[] salt = Bench.random(16);
        Checks.require(Arrays.equals(stack.derive(password, salt), BouncySymmetric.argon2id(password, salt)),
                lib + " flow Argon2id");
        byte[] root = Flows.merkleRoot(stack, new byte[LEAVES]);
        Checks.require(HexFormat.of().formatHex(root).equals(MERKLE_ZERO_ROOT), lib + " flow merkle root");
        byte[] data = Bench.random(Sizes.MIB);
        Checks.require(Arrays.equals(Flows.encryptedBackup(stack, key, data), data), lib + " flow backup restores");
        if (stack.hasP256()) {
            byte[] es256 = stack.signP256(msg);
            Checks.require(es256.length == 64 && stack.verifyP256(msg, es256) && !stack.verifyP256(altered(msg), es256),
                    lib + " flow ES256");
        }
    }

    private static byte[] altered(byte[] b) {
        byte[] copy = b.clone();
        copy[copy.length - 1] ^= 1;
        return copy;
    }

    private boolean refuses(byte[] key, byte[] sealed) {
        try {
            stack.open(key, sealed);
            return false;
        } catch (Exception e) {
            return true;
        }
    }

    /** Times the flows. */
    public void run(Bench b) throws Exception {
        byte[] key = Bench.random(32);
        byte[] msg = Bench.random(Sizes.KIB);
        byte[] password = Bench.random(32);
        byte[] salt = Bench.random(16);
        byte[] file = Bench.random(Sizes.MIB);
        byte[] data = Bench.random(BACKUP);
        byte[] leaves = Bench.random(LEAVES);
        measure(b, "flow-password-file", Sizes.MIB, () -> Flows.passwordFile(stack, password, salt, file));
        measure(b, "flow-signed-message", Sizes.KIB, () -> Flows.signedMessage(stack, key, msg));
        measure(b, "flow-pq-message", Sizes.KIB, () -> Flows.pqMessage(stack, msg));
        measure(b, "flow-encrypted-backup", BACKUP, () -> Flows.encryptedBackup(stack, key, data)[0]);
        measure(b, "flow-merkle-tree", LEAVES, () -> Flows.merkleRoot(stack, leaves)[0]);
        if (stack.hasP256()) {
            byte[] token = Bench.random(TOKEN);
            measure(b, "flow-token-es256", TOKEN, () -> Flows.tokenEs256(stack, token));
        }
        byte[] request = stack.seal(key, msg);
        b.measureBatch(lib, version, "flow-parallel-api", Sizes.KIB, notes, WARMUP_REQUESTS,
                n -> Flows.parallelApi(stack, key, request, n));
    }

    private void measure(Bench b, String op, int size, Bench.Op body) throws Exception {
        b.measure(lib, version, op, size, notes, body);
    }
}
