namespace CipherBirdNet;

/// <summary>Ed25519 for a <see cref="Recipe"/> (id 1). Give the secret key to sign, the public key to verify, or both.</summary>
public sealed class Ed25519Signature : SignatureScheme, IBuiltin
{
    private readonly byte[]? _secretKey;
    private readonly byte[]? _publicKey;

    /// <summary>Holds private copies of the keys given.</summary>
    /// <param name="secretKey">The 64-byte secret key, to sign.</param>
    /// <param name="publicKey">The 32-byte public key, to verify.</param>
    public Ed25519Signature(byte[]? secretKey = null, byte[]? publicKey = null)
    {
        _secretKey = (byte[]?)secretKey?.Clone();
        _publicKey = (byte[]?)publicKey?.Clone();
    }

    /// <inheritdoc/>
    public override int Id => 1;

    /// <inheritdoc/>
    public override string Label => "ed25519";

    /// <inheritdoc/>
    /// <exception cref="CipherBirdException">No secret key was given.</exception>
    public override byte[] Sign(byte[] message)
        => CipherBird.Ed25519Sign(message, _secretKey ?? throw new CipherBirdException("cipherbird: Ed25519Signature has no secret key"));

    /// <inheritdoc/>
    public override bool Verify(byte[] message, byte[] signature)
        => _publicKey is not null && CipherBird.Ed25519Verify(message, signature, _publicKey);
}
