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

    /// <summary>Whether this platform can measure physical noise for <see cref="TrueRandomBytes"/>.</summary>
    public static bool TrueRandomAvailable => NativeMethods.cipherbird_true_random_available() == 1;

    /// <summary>
    /// Random bytes made from physical noise measured during the call:
    /// processor timing, health-tested, extracted and mixed with the system
    /// generator, so the result is never weaker than <see cref="RandomBytes"/>.
    /// It takes about 2 ms plus 1 ms per 32 bytes and keeps a second core busy
    /// meanwhile: use it for keys and seeds.
    /// </summary>
    /// <param name="length">How many bytes, 1 to 65536.</param>
    /// <returns>A new array of <paramref name="length"/> bytes.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="length"/> is negative.</exception>
    /// <exception cref="CipherBirdException">The length is out of range, the platform cannot measure noise, or the noise failed its tests.</exception>
    public static byte[] TrueRandomBytes(int length)
        => Interop.Take(NativeMethods.cipherbird_true_random_bytes(Interop.Length(length, nameof(length)), out var o), o);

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
