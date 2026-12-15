using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Signers;

namespace CipherBirdBench;

/// <summary>BouncyCastle.Cryptography's Ed25519 under one key, with a signer and a verifier per thread.</summary>
public sealed class BouncyEd25519
{
    private readonly ThreadLocal<ISigner> signers;
    private readonly ThreadLocal<ISigner> verifiers;

    /// <summary>A fresh key.</summary>
    public BouncyEd25519()
    {
        var keys = BouncyAsymmetric.Ed25519Generator().GenerateKeyPair();
        signers = new(() => BouncyAsymmetric.Signer(new Ed25519Signer(), keys, true));
        verifiers = new(() => BouncyAsymmetric.Signer(new Ed25519Signer(), keys, false));
    }

    /// <summary>The signature of <paramref name="msg"/>.</summary>
    public byte[] Sign(ReadOnlySpan<byte> msg)
    {
        var s = signers.Value!;
        s.BlockUpdate(msg);
        return s.GenerateSignature();
    }

    /// <summary>True when <paramref name="sig"/> is the signature of <paramref name="msg"/>.</summary>
    public bool Verify(ReadOnlySpan<byte> msg, byte[] sig)
    {
        var s = verifiers.Value!;
        s.BlockUpdate(msg);
        return s.VerifySignature(sig);
    }
}
