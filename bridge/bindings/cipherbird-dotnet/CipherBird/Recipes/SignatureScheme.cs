namespace CipherBirdNet;

/// <summary>How a <see cref="Recipe"/> signs and verifies the plaintext.</summary>
/// <remarks>
/// Subclass it for another algorithm, with an id from 128 to 255; a scheme
/// that holds only a public key throws from <see cref="Sign"/>. The signature
/// is applied before encryption, so it stays confidential. A custom scheme is
/// verified only through <see cref="Recipe.VerifiedWith"/>.
/// </remarks>
public abstract class SignatureScheme
{
    /// <summary>The id recorded in the envelope header: 1 and 2 built in, 128 to 255 custom.</summary>
    public abstract int Id { get; }

    /// <summary>A readable name, shown by <see cref="Recipe.Describe"/>.</summary>
    public abstract string Label { get; }

    /// <summary>Signs <paramref name="message"/>.</summary>
    /// <param name="message">The plaintext.</param>
    /// <returns>The signature.</returns>
    public abstract byte[] Sign(byte[] message);

    /// <summary>Verifies a signature over <paramref name="message"/>.</summary>
    /// <param name="message">The plaintext.</param>
    /// <param name="signature">The signature to check.</param>
    /// <returns>True when it holds.</returns>
    public abstract bool Verify(byte[] message, byte[] signature);
}
