namespace CipherBirdNet;

/// <summary>A passphrase stretched with Argon2id at the recipe's cost (id 1).</summary>
public sealed class PassphraseKeySource : KeySource, IBuiltin
{
    private readonly string _passphrase;

    /// <summary>Uses <paramref name="passphrase"/>.</summary>
    /// <param name="passphrase">The passphrase; must not contain a NUL character.</param>
    /// <exception cref="ArgumentNullException"><paramref name="passphrase"/> is null.</exception>
    public PassphraseKeySource(string passphrase)
    {
        ArgumentNullException.ThrowIfNull(passphrase);
        _passphrase = passphrase;
    }

    /// <inheritdoc/>
    public override int Id => 1;

    /// <inheritdoc/>
    public override string Label => "passphrase";

    /// <inheritdoc/>
    public override byte[] DeriveRoot(byte[] salt, ulong argon2Ops, ulong argon2Memory)
        => CipherBird.Argon2idDerive(_passphrase, salt, 32, argon2Ops, argon2Memory);
}
