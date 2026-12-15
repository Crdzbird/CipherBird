using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace CipherBirdBench;

/// <summary>
/// X25519 with a fresh key and ML-KEM-768, both from BouncyCastle.Cryptography,
/// which has no hybrid KEM of its own.
/// </summary>
public sealed class BouncyHybridKem
{
    private const int KemSecret = 32;

    private static readonly SecureRandom Rng = new();
    private readonly Func<byte[], byte[]> combine;
    private readonly X25519PrivateKeyParameters dh = new(Rng);
    private readonly X25519PublicKeyParameters dhPublic;
    private readonly (MLKemEncapsulator Encapsulator, MLKemDecapsulator Decapsulator) kem = BouncyPq.KemPair();

    /// <summary>Fresh keys; <paramref name="combine"/> turns the two secrets, ML-KEM's first, into the key.</summary>
    public BouncyHybridKem(Func<byte[], byte[]> combine)
    {
        this.combine = combine;
        dhPublic = dh.GeneratePublicKey();
    }

    /// <summary>The ciphertext is ML-KEM's, then the fresh X25519 public key.</summary>
    public (byte[] Ciphertext, byte[] Key) Encaps()
    {
        var fresh = new X25519PrivateKeyParameters(Rng);
        var (kemCiphertext, secret) = BouncyPq.Encapsulate(kem.Encapsulator);
        byte[] ciphertext = [.. kemCiphertext, .. fresh.GeneratePublicKey().GetEncoded()];
        return (ciphertext, Combine(secret, fresh, dhPublic));
    }

    /// <summary>The key in <paramref name="ciphertext"/>.</summary>
    public byte[] Decaps(byte[] ciphertext)
    {
        int kemBytes = kem.Decapsulator.EncapsulationLength;
        byte[] secret = BouncyPq.Decapsulate(kem.Decapsulator, ciphertext[..kemBytes]);
        return Combine(secret, dh, new X25519PublicKeyParameters(ciphertext, kemBytes));
    }

    private byte[] Combine(byte[] secret, X25519PrivateKeyParameters own, X25519PublicKeyParameters peer)
    {
        byte[] both = new byte[KemSecret + X25519PrivateKeyParameters.SecretSize];
        secret.CopyTo(both, 0);
        own.GenerateSecret(peer, both, KemSecret);
        return combine(both);
    }
}
