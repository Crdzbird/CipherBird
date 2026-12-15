namespace CipherBirdNet;

/// <summary>
/// The key derived from a media file's contents (id 2): "the file is the
/// key", reproducible on any machine. See <see cref="CipherBird.KeyFromFileDeterministic"/>.
/// </summary>
public sealed class KeyFileSource : KeySource, IBuiltin
{
    private readonly string _path;

    /// <summary>Uses the file at <paramref name="path"/>.</summary>
    /// <param name="path">The key file.</param>
    /// <exception cref="ArgumentNullException"><paramref name="path"/> is null.</exception>
    public KeyFileSource(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        _path = path;
    }

    /// <inheritdoc/>
    public override int Id => 2;

    /// <inheritdoc/>
    public override string Label => "keyFile";

    /// <inheritdoc/>
    public override byte[] DeriveRoot(byte[] salt, ulong argon2Ops, ulong argon2Memory)
        => CipherBird.KeyFromFileDeterministic(_path);
}
