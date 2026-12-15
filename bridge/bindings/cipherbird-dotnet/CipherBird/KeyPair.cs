using System.Security.Cryptography;

namespace CipherBirdNet;

/// <summary>
/// A public key and its secret key, as every key generator returns them.
/// Dispose it (or call <see cref="Wipe"/>) to clear the secret key once it
/// is no longer needed; the public key is left as it is. It deconstructs, so
/// <c>var (publicKey, secretKey) = CipherBird.Ed25519Keygen();</c> works.
/// </summary>
public sealed class KeyPair : IDisposable
{
    /// <summary>Creates a pair from the two keys; the pair takes ownership of both arrays.</summary>
    /// <param name="publicKey">The public key.</param>
    /// <param name="secretKey">The secret key.</param>
    /// <exception cref="ArgumentNullException">Either key is null.</exception>
    public KeyPair(byte[] publicKey, byte[] secretKey)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        ArgumentNullException.ThrowIfNull(secretKey);
        PublicKey = publicKey;
        SecretKey = secretKey;
    }

    /// <summary>The public key, safe to share.</summary>
    public byte[] PublicKey { get; }

    /// <summary>The secret key. All zero after <see cref="Wipe"/> or <see cref="Dispose"/>.</summary>
    public byte[] SecretKey { get; }

    /// <summary>Splits the pair into its two keys.</summary>
    /// <param name="publicKey">Receives <see cref="PublicKey"/>.</param>
    /// <param name="secretKey">Receives <see cref="SecretKey"/>.</param>
    public void Deconstruct(out byte[] publicKey, out byte[] secretKey)
    {
        publicKey = PublicKey;
        secretKey = SecretKey;
    }

    /// <summary>Overwrites the secret key with zeros. Safe to call more than once.</summary>
    public void Wipe() => CryptographicOperations.ZeroMemory(SecretKey);

    /// <summary>Same as <see cref="Wipe"/>.</summary>
    public void Dispose() => Wipe();
}
