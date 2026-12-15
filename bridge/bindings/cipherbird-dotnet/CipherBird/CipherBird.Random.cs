using CipherBirdNet.Native;

namespace CipherBirdNet;

public static partial class CipherBird
{
    /// <summary>Cryptographically secure random bytes from the operating system's generator.</summary>
    /// <param name="length">How many bytes; 32 makes a key for any cipher here.</param>
    /// <returns>A new array of <paramref name="length"/> random bytes.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="length"/> is negative.</exception>
    /// <exception cref="CipherBirdException">The generator failed.</exception>
    public static byte[] RandomBytes(int length)
        => Interop.Take(NativeMethods.cipherbird_random_bytes(Interop.Length(length, nameof(length)), out var o), o);

    /// <summary>
    /// Compares two byte strings in constant time, so the time taken does not
    /// reveal where they differ. Use it for MACs, tags and tokens.
    /// </summary>
    /// <param name="a">The first value.</param>
    /// <param name="b">The second value.</param>
    /// <returns>True when both have the same length and the same bytes.</returns>
    public static unsafe bool SecureEqual(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
    {
        fixed (byte* pa = a)
        fixed (byte* pb = b)
            return Interop.Holds(NativeMethods.cipherbird_secure_equal(pa, (nuint)a.Length, pb, (nuint)b.Length));
    }
}
