using System.Security.Cryptography;

namespace CipherBirdNet;

/// <summary>
/// The result of a KEM encapsulation: the ciphertext to send to the holder
/// of the secret key, and the shared secret both sides end up with. Dispose
/// it (or call <see cref="Wipe"/>) to clear the shared secret. It
/// deconstructs: <c>var (ciphertext, sharedSecret) = CipherBird.MlKemEncapsulate(publicKey);</c>.
/// </summary>
public sealed class Encapsulation : IDisposable
{
    /// <summary>Creates a result from its two parts; it takes ownership of both arrays.</summary>
    /// <param name="ciphertext">The KEM ciphertext.</param>
    /// <param name="sharedSecret">The shared secret.</param>
    /// <exception cref="ArgumentNullException">Either part is null.</exception>
    public Encapsulation(byte[] ciphertext, byte[] sharedSecret)
    {
        ArgumentNullException.ThrowIfNull(ciphertext);
        ArgumentNullException.ThrowIfNull(sharedSecret);
        Ciphertext = ciphertext;
        SharedSecret = sharedSecret;
    }

    /// <summary>The ciphertext, safe to send.</summary>
    public byte[] Ciphertext { get; }

    /// <summary>The 32-byte shared secret. All zero after <see cref="Wipe"/> or <see cref="Dispose"/>.</summary>
    public byte[] SharedSecret { get; }

    /// <summary>Splits the result into its two parts.</summary>
    /// <param name="ciphertext">Receives <see cref="Ciphertext"/>.</param>
    /// <param name="sharedSecret">Receives <see cref="SharedSecret"/>.</param>
    public void Deconstruct(out byte[] ciphertext, out byte[] sharedSecret)
    {
        ciphertext = Ciphertext;
        sharedSecret = SharedSecret;
    }

    /// <summary>Overwrites the shared secret with zeros. Safe to call more than once.</summary>
    public void Wipe() => CryptographicOperations.ZeroMemory(SharedSecret);

    /// <summary>Same as <see cref="Wipe"/>.</summary>
    public void Dispose() => Wipe();
}
