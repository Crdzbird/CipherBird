using System.Security.Cryptography;

namespace CipherBirdNet;

/// <summary>
/// Secret material with a definite end of life. <see cref="Dispose"/> or
/// <see cref="Wipe"/> overwrites the bytes with zeros and every later access
/// throws, so a key cannot linger on the heap unnoticed. Use it in a
/// <c>using</c> declaration.
/// </summary>
/// <remarks>
/// The .NET garbage collector may have copied an array before it was
/// wrapped; wrap a secret as soon as it is created, with <see cref="Take"/>.
/// </remarks>
public sealed class SecretBytes : IDisposable
{
    private readonly byte[] _bytes;
    private bool _wiped;

    private SecretBytes(byte[] bytes) => _bytes = bytes;

    /// <summary>Wraps <paramref name="bytes"/> without copying; wiping clears that array.</summary>
    /// <param name="bytes">The secret, which now belongs to the wrapper.</param>
    /// <returns>The wrapper.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="bytes"/> is null.</exception>
    public static SecretBytes Take(byte[] bytes)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        return new SecretBytes(bytes);
    }

    /// <summary>Wraps a private copy of <paramref name="bytes"/>; the caller still owns and should clear the original.</summary>
    /// <param name="bytes">The secret to copy.</param>
    /// <returns>The wrapper.</returns>
    public static SecretBytes Copy(ReadOnlySpan<byte> bytes) => new(bytes.ToArray());

    /// <summary>The live bytes, not a copy.</summary>
    /// <exception cref="ObjectDisposedException">The secret was wiped.</exception>
    public byte[] Bytes
    {
        get
        {
            ObjectDisposedException.ThrowIf(_wiped, this);
            return _bytes;
        }
    }

    /// <summary>The live bytes as a read-only span, for passing to any CipherBird method.</summary>
    /// <returns>A view of the secret.</returns>
    /// <exception cref="ObjectDisposedException">The secret was wiped.</exception>
    public ReadOnlySpan<byte> AsSpan() => Bytes;

    /// <summary>The number of bytes, still readable after the wipe.</summary>
    public int Length => _bytes.Length;

    /// <summary>Whether <see cref="Wipe"/> or <see cref="Dispose"/> has run.</summary>
    public bool IsWiped => _wiped;

    /// <summary>Overwrites the bytes with zeros. Safe to call more than once.</summary>
    public void Wipe()
    {
        if (_wiped) return;
        _wiped = true;
        CryptographicOperations.ZeroMemory(_bytes);
    }

    /// <summary>Same as <see cref="Wipe"/>.</summary>
    public void Dispose() => Wipe();
}
