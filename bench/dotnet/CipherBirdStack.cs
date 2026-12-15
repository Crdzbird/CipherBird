using CipherBirdNet;
using CB = CipherBirdNet.CipherBird;

namespace CipherBirdBench;

/// <summary>CipherBird's .NET binding as an IFlowStack.</summary>
public sealed class CipherBirdStack : IFlowStack
{
    /// <summary>How the flows use the binding.</summary>
    public const string Notes = ".NET binding; the hybrid KEM is the binding's own, X25519 with ML-KEM-768";

    private readonly KeyPair ed = CB.Ed25519Keygen();
    private readonly KeyPair kem = CB.HybridKemKeygen();
    private readonly KeyPair? p256 = CB.P256Available() ? CB.P256GenerateKey() : null;

    /// <inheritdoc/>
    public bool HasP256 => p256 is not null;

    /// <inheritdoc/>
    public byte[] Derive(byte[] password, byte[] salt) => CB.Argon2idDerive(password, salt, Sizes.Key, 3, 65536UL * 1024);

    /// <inheritdoc/>
    public byte[] Seal(byte[] key, ReadOnlySpan<byte> msg) => CB.Aes256GcmEncrypt(msg, key);

    /// <inheritdoc/>
    public byte[] Open(byte[] key, ReadOnlySpan<byte> sealedMsg) => CB.Aes256GcmDecrypt(sealedMsg, key);

    /// <inheritdoc/>
    public byte[] Sha256(ReadOnlySpan<byte> msg) => CB.Sha256(msg);

    /// <inheritdoc/>
    public byte[] Sign(ReadOnlySpan<byte> msg) => CB.Ed25519Sign(msg, ed.SecretKey);

    /// <inheritdoc/>
    public bool Verify(ReadOnlySpan<byte> msg, byte[] sig) => CB.Ed25519Verify(msg, sig, ed.PublicKey);

    /// <inheritdoc/>
    public (byte[] Ciphertext, byte[] Key) Encaps()
    {
        var (ciphertext, sharedSecret) = CB.HybridKemEncapsulate(kem.PublicKey);
        return (ciphertext, sharedSecret);
    }

    /// <inheritdoc/>
    public byte[] Decaps(byte[] ciphertext) => CB.HybridKemDecapsulate(ciphertext, kem.SecretKey);

    /// <inheritdoc/>
    public byte[] SignP256(ReadOnlySpan<byte> msg) => CB.P256Sign(p256!.SecretKey, msg);

    /// <inheritdoc/>
    public bool VerifyP256(ReadOnlySpan<byte> msg, byte[] sig) => CB.P256Verify(p256!.PublicKey, msg, sig);
}
