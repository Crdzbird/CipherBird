namespace CipherBirdNet.Tests;

/// <summary>Base class of every test class: initializes the engine first.</summary>
public abstract class EngineTest
{
    /// <summary>Initializes the engine; Init is idempotent.</summary>
    protected EngineTest() => CipherBird.Init();

    /// <summary>Lowercase hex of <paramref name="bytes"/>.</summary>
    protected static string Hex(byte[] bytes) => Convert.ToHexString(bytes).ToLowerInvariant();

    /// <summary>The bytes of a hex string.</summary>
    protected static byte[] Bytes(string hex) => Convert.FromHexString(hex);

    /// <summary>The exception <paramref name="action"/> throws, asserting it is a CipherBirdException.</summary>
    protected static CipherBirdException Fails(Action action) => Assert.Throws<CipherBirdException>(action);

    /// <summary>A binary PPM of pseudo-random pixels, a carrier and key file the engine reads.</summary>
    protected static byte[] NoisePpm(int width, int height, uint seed)
    {
        var head = System.Text.Encoding.ASCII.GetBytes($"P6\n{width} {height}\n255\n");
        var body = new byte[width * height * 3];
        var s = seed == 0 ? 1u : seed;
        for (var i = 0; i < body.Length; i++)
        {
            s ^= s << 13;
            s ^= s >> 17;
            s ^= s << 5;
            body[i] = (byte)s;
        }
        return head.Concat(body).ToArray();
    }
}
