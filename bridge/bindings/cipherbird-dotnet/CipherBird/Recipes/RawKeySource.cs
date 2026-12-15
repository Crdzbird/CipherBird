namespace CipherBirdNet;

/// <summary>A 32-byte full-entropy key used as it is (id 0), such as a KEM shared secret or a key from <see cref="CipherBird.RandomBytes"/>.</summary>
public sealed class RawKeySource : KeySource, IBuiltin
{
    private readonly byte[] _key;

    /// <summary>Holds a private copy of <paramref name="key"/>.</summary>
    /// <param name="key">Exactly 32 bytes.</param>
    /// <exception cref="ArgumentException"><paramref name="key"/> is not 32 bytes.</exception>
    public RawKeySource(ReadOnlySpan<byte> key)
    {
        if (key.Length != 32)
            throw new ArgumentException($"cipherbird: root key must be exactly 32 bytes, got {key.Length}", nameof(key));
        _key = key.ToArray();
    }

    /// <inheritdoc/>
    public override int Id => 0;

    /// <inheritdoc/>
    public override string Label => "raw";

    /// <inheritdoc/>
    public override byte[] DeriveRoot(byte[] salt, ulong argon2Ops, ulong argon2Memory) => _key;
}
