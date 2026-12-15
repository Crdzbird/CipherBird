namespace CipherBirdNet;

/// <summary>Ed25519 + ML-DSA-65 for a <see cref="Recipe"/> (id 2); a forgery needs breaking both.</summary>
public sealed class HybridSignature : SignatureScheme, IBuiltin
{
    private readonly byte[]? _secretKey;
    private readonly byte[]? _publicKey;

    /// <summary>Holds private copies of the keys given.</summary>
    /// <param name="secretKey">The hybrid secret key from <see cref="CipherBird.HybridSigKeygen"/>, to sign.</param>
    /// <param name="publicKey">The hybrid public key, to verify.</param>
    public HybridSignature(byte[]? secretKey = null, byte[]? publicKey = null)
    {
        _secretKey = (byte[]?)secretKey?.Clone();
        _publicKey = (byte[]?)publicKey?.Clone();
    }

    /// <inheritdoc/>
    public override int Id => 2;

    /// <inheritdoc/>
    public override string Label => "hybrid";

    /// <inheritdoc/>
    /// <exception cref="CipherBirdException">No secret key was given.</exception>
    public override byte[] Sign(byte[] message)
        => CipherBird.HybridSigSign(message, _secretKey ?? throw new CipherBirdException("cipherbird: HybridSignature has no secret key"));

    /// <inheritdoc/>
    public override bool Verify(byte[] message, byte[] signature)
        => _publicKey is not null && CipherBird.HybridSigVerify(message, signature, _publicKey);
}
