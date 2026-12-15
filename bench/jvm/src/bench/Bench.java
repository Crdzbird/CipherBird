package bench;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/**
 * Times operations by the rules of bench/README.md (warm up, then batches until
 * the time is up and at least five batches ran, median batch) and writes one
 * JSON line per result.
 */
public final class Bench implements AutoCloseable {
    /** One timed iteration; its result is folded into a sink so the work is kept. */
    @FunctionalInterface
    public interface Op {
        long run() throws Exception;
    }

    /** {@code n} iterations run by the body itself, for work its own threads share. */
    @FunctionalInterface
    public interface Batch {
        long run(long n) throws Exception;
    }

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final int MIN_BATCHES = 5;

    private final long warmupNs;
    private final long durationNs;
    private final long batchNs;
    private final PrintStream out;
    private long sink;

    /** A bench writing to {@code path}; quick mode spends about 0.1 s per operation. */
    public Bench(boolean quick, Path path) throws IOException {
        warmupNs = quick ? 20_000_000L : 200_000_000L;
        durationNs = quick ? 80_000_000L : 1_000_000_000L;
        batchNs = quick ? 10_000_000L : 100_000_000L;
        Files.createDirectories(path.toAbsolutePath().getParent());
        out = new PrintStream(Files.newOutputStream(path), true, StandardCharsets.US_ASCII);
    }

    /** Fresh random bytes from the platform CSPRNG. */
    public static byte[] random(int n) {
        byte[] b = new byte[n];
        RANDOM.nextBytes(b);
        return b;
    }

    /** Steps a nonce as a little-endian counter, so no key and nonce pair repeats. */
    public static byte[] next(byte[] nonce) {
        for (int i = 0; i < nonce.length; i++) {
            if (++nonce[i] != 0) {
                break;
            }
        }
        return nonce;
    }

    /** Times {@code body} and writes its record. */
    public void measure(String lib, String version, String op, int size, String notes, Op body) throws Exception {
        measureBatch(lib, version, op, size, notes, 1, n -> {
            long sum = 0;
            for (long i = 0; i < n; i++) {
                sum += body.run();
            }
            return sum;
        });
    }

    /** Like {@link #measure}, with a body that runs a batch; it warms up {@code step} iterations at a time. */
    public void measureBatch(String lib, String version, String op, int size, String notes, long step, Batch body)
            throws Exception {
        long start = System.nanoTime();
        long warm = 0;
        while (System.nanoTime() - start < warmupNs) {
            sink += body.run(step);
            warm += step;
        }
        double estimate = (double) (System.nanoTime() - start) / warm;
        long iters = Math.max(1, Math.round(batchNs / estimate));
        List<Double> perOp = new ArrayList<>();
        long begin = System.nanoTime();
        while (System.nanoTime() - begin < durationNs || perOp.size() < MIN_BATCHES) {
            long t0 = System.nanoTime();
            sink += body.run(iters);
            perOp.add((double) (System.nanoTime() - t0) / iters);
        }
        write(lib, version, op, size, iters, median(perOp), notes);
    }

    private static double median(List<Double> values) {
        double[] v = values.stream().mapToDouble(Double::doubleValue).toArray();
        Arrays.sort(v);
        int m = v.length / 2;
        return v.length % 2 == 1 ? v[m] : (v[m - 1] + v[m]) / 2;
    }

    private void write(String lib, String version, String op, int size, long iters, double ns, String notes) {
        String mb = size == 0 ? "null" : String.format(Locale.ROOT, "%.3f", size / ns * 1000);
        String line = String.format(Locale.ROOT,
                "{\"harness\":\"java\",\"lang\":\"java\",\"lib\":%s,\"lib_version\":%s,\"op\":%s,\"size\":%d,"
                        + "\"iters\":%d,\"ns_per_op\":%.3f,\"mb_per_s\":%s,\"notes\":%s}",
                quote(lib), quote(version), quote(op), size, iters, ns, mb, quote(notes));
        out.println(line);
        System.err.printf(Locale.ROOT, "%-12s %-28s %8d %14.1f ns%n", lib, op, size, ns);
    }

    private static String quote(String s) {
        return "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"") + "\"";
    }

    /** The sum of every result, printed so the JIT cannot drop the timed work. */
    public long sink() {
        return sink;
    }

    @Override
    public void close() {
        out.close();
    }
}
