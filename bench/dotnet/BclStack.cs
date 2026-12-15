using System.Security.Cryptography;

namespace CipherBirdBench;

/// <summary>System.Security.Cryptography as an IFlowStack, with the parts .NET 8 lacks from BouncyCastle.Cryptography.</summary>
public sealed class BclStack : IFlowStack
{
    /// <summary>How the flows use the two libraries.</summary>
    public const string Notes = "AES-GCM, SHA-256, HKDF and ECDSA from .NET; Ed25519, X25519, ML-KEM-768 and Argon2id from "
        + "BouncyCastle.Cryptography, because .NET 8 lacks them; the hybrid KEM is X25519 and ML-KEM-768 combined with HKDF-SHA256";

    private const int Nonce = 12;
    private const int Tag = 16;

    private readonly BouncyEd25519 ed = new();
    private readonly ECDsa p256 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly BouncyHybridKem kem = new(secrets => HKDF.DeriveKey(HashAlgorithmName.SHA256, secrets, Sizes.Key));

    /// <inheritdoc/>
    public byte[] Derive(byte[] password, byte[] salt) => BouncySymmetric.Argon2id(password, salt);

    /// <inheritdoc/>
    public byte[] Seal(byte[] key, ReadOnlySpan<byte> msg)
    {
        byte[] output = new byte[Nonce + msg.Length + Tag];
        var nonce = output.AsSpan(0, Nonce);
        RandomNumberGenerator.Fill(nonce);
        using var gcm = new AesGcm(key, Tag);
        gcm.Encrypt(nonce, msg, output.AsSpan(Nonce, msg.Length), output.AsSpan(Nonce + msg.Length));
        return output;
    }

    /// <inheritdoc/>
    public byte[] Open(byte[] key, ReadOnlySpan<byte> sealedMsg)
    {
        byte[] output = new byte[sealedMsg.Length - Nonce - Tag];
        using var gcm = new AesGcm(key, Tag);
        gcm.Decrypt(sealedMsg[..Nonce], sealedMsg[Nonce..^Tag], sealedMsg[^Tag..], output);
        return output;
    }

    /// <inheritdoc/>
    public byte[] Sha256(ReadOnlySpan<byte> msg) => SHA256.HashData(msg);

    /// <inheritdoc/>
    public byte[] Sign(ReadOnlySpan<byte> msg) => ed.Sign(msg);

    /// <inheritdoc/>
    public bool Verify(ReadOnlySpan<byte> msg, byte[] sig) => ed.Verify(msg, sig);

    /// <inheritdoc/>
    public (byte[] Ciphertext, byte[] Key) Encaps() => kem.Encaps();

    /// <inheritdoc/>
    public byte[] Decaps(byte[] ciphertext) => kem.Decaps(ciphertext);

    /// <inheritdoc/>
    public byte[] SignP256(ReadOnlySpan<byte> msg) => p256.SignData(msg, HashAlgorithmName.SHA256);

    /// <inheritdoc/>
    public bool VerifyP256(ReadOnlySpan<byte> msg, byte[] sig) => p256.VerifyData(msg, sig, HashAlgorithmName.SHA256);
}
