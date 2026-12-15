using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace CipherBirdBench;

/// <summary>
/// Times operations by the rules of bench/README.md (warm up, then batches
/// until the time is up and at least five batches ran, median batch) and
/// writes one JSON line per result.
/// </summary>
public sealed class Bench : IDisposable
{
    private const int MinBatches = 5;
    private static readonly double NsPerTick = 1e9 / Stopwatch.Frequency;

    private readonly double warmupNs;
    private readonly double durationNs;
    private readonly double batchNs;
    private readonly StreamWriter output;
    private long sink;

    /// <summary>A bench writing to <paramref name="path"/>; quick mode spends about 0.1 s per operation.</summary>
    public Bench(bool quick, string path)
    {
        warmupNs = quick ? 20e6 : 200e6;
        durationNs = quick ? 80e6 : 1e9;
        batchNs = quick ? 10e6 : 100e6;
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        output = new StreamWriter(path, false, new ASCIIEncoding()) { AutoFlush = true, NewLine = "\n" };
    }

    /// <summary>The sum of every result, printed so the JIT cannot drop the timed work.</summary>
    public long Sink => sink;

    /// <summary>Fresh random bytes from the platform CSPRNG.</summary>
    public static byte[] Random(int n) => RandomNumberGenerator.GetBytes(n);

    /// <summary>Steps a nonce as a little-endian counter, so no key and nonce pair repeats.</summary>
    public static byte[] Next(byte[] nonce)
    {
        for (int i = 0; i < nonce.Length; i++)
        {
            if (++nonce[i] != 0)
            {
                break;
            }
        }
        return nonce;
    }

    /// <summary>Times <paramref name="body"/> and writes its record.</summary>
    public void Measure(string lib, string version, string op, int size, string notes, Func<long> body)
        => MeasureBatch(lib, version, op, size, notes, 1, n =>
        {
            long sum = 0;
            for (long i = 0; i < n; i++)
            {
                sum += body();
            }
            return sum;
        });

    /// <summary>
    /// Like <see cref="Measure"/>, with a body that runs the number of iterations it is given,
    /// for work its own threads share; it warms up <paramref name="step"/> iterations at a time.
    /// </summary>
    public void MeasureBatch(string lib, string version, string op, int size, string notes, long step, Func<long, long> body)
    {
        long start = Stopwatch.GetTimestamp();
        long warm = 0;
        while ((Stopwatch.GetTimestamp() - start) * NsPerTick < warmupNs)
        {
            sink += body(step);
            warm += step;
        }
        double estimate = (Stopwatch.GetTimestamp() - start) * NsPerTick / warm;
        long iters = Math.Max(1, (long)Math.Round(batchNs / estimate));
        var perOp = new List<double>();
        long begin = Stopwatch.GetTimestamp();
        while ((Stopwatch.GetTimestamp() - begin) * NsPerTick < durationNs || perOp.Count < MinBatches)
        {
            long t0 = Stopwatch.GetTimestamp();
            sink += body(iters);
            perOp.Add((Stopwatch.GetTimestamp() - t0) * NsPerTick / iters);
        }
        Write(lib, version, op, size, iters, Median(perOp), notes);
    }

    private static double Median(List<double> values)
    {
        var v = values.OrderBy(x => x).ToArray();
        int m = v.Length / 2;
        return v.Length % 2 == 1 ? v[m] : (v[m - 1] + v[m]) / 2;
    }

    private void Write(string lib, string version, string op, int size, long iters, double ns, string notes)
    {
        var c = CultureInfo.InvariantCulture;
        string mb = size == 0 ? "null" : (size / ns * 1000).ToString("F3", c);
        output.WriteLine(string.Format(c,
            "{{\"harness\":\"dotnet\",\"lang\":\"dotnet\",\"lib\":{0},\"lib_version\":{1},\"op\":{2},\"size\":{3},"
            + "\"iters\":{4},\"ns_per_op\":{5:F3},\"mb_per_s\":{6},\"notes\":{7}}}",
            Quote(lib), Quote(version), Quote(op), size, iters, ns, mb, Quote(notes)));
        Console.Error.WriteLine(string.Format(c, "{0,-30} {1,-28} {2,8} {3,14:F1} ns", lib, op, size, ns));
    }

    private static string Quote(string s) => "\"" + s.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"";

    /// <inheritdoc/>
    public void Dispose() => output.Dispose();
}
