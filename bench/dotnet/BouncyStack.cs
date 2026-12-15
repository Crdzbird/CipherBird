using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace CipherBirdBench;

/// <summary>BouncyCastle.Cryptography as an IFlowStack.</summary>
public sealed class BouncyStack : IFlowStack
{
    /// <summary>How the flows use the library.</summary>
    public static readonly string Notes = BouncySymmetric.GcmNote(
        "managed C#; the hybrid KEM is X25519 and ML-KEM-768 combined with HKDF-SHA256");

    private const int Nonce = 12;
    private const int Tag = 16;

    private readonly ThreadLocal<SecureRandom> random = new(() => new SecureRandom());
    private readonly ThreadLocal<IAeadCipher> gcm = new(BouncySymmetric.Gcm);
    private readonly ThreadLocal<Sha256Digest> sha256 = new(() => new Sha256Digest());
    private readonly BouncyEd25519 ed = new();
    private readonly BouncyHybridKem kem = new(Hkdf);
    private readonly ISigner p256Sign;
    private readonly ISigner p256Verify;

    /// <summary>Fresh keys.</summary>
    public BouncyStack()
    {
        var keys = BouncyAsymmetric.EcKeys("secp256r1");
        p256Sign = BouncyAsymmetric.Signer(Es256(), keys, true);
        p256Verify = BouncyAsymmetric.Signer(Es256(), keys, false);
    }

    private static DsaDigestSigner Es256() =>
        new(new ECDsaSigner(new HMacDsaKCalculator(new Sha256Digest())), new Sha256Digest(), PlainDsaEncoding.Instance);

    private static byte[] Hkdf(byte[] secrets)
    {
        var hkdf = new HkdfBytesGenerator(new Sha256Digest());
        hkdf.Init(new HkdfParameters(secrets, null, null));
        byte[] output = new byte[Sizes.Key];
        hkdf.GenerateBytes(output, 0, output.Length);
        return output;
    }

    /// <inheritdoc/>
    public byte[] Derive(byte[] password, byte[] salt) => BouncySymmetric.Argon2id(password, salt);

    /// <inheritdoc/>
    public byte[] Seal(byte[] key, ReadOnlySpan<byte> msg)
    {
        byte[] nonce = new byte[Nonce];
        random.Value!.NextBytes(nonce);
        byte[] output = new byte[Nonce + msg.Length + Tag];
        nonce.CopyTo(output, 0);
        Run(true, key, nonce, msg, output.AsSpan(Nonce));
        return output;
    }

    /// <inheritdoc/>
    public byte[] Open(byte[] key, ReadOnlySpan<byte> sealedMsg)
    {
        byte[] output = new byte[sealedMsg.Length - Nonce - Tag];
        Run(false, key, sealedMsg[..Nonce].ToArray(), sealedMsg[Nonce..], output);
        return output;
    }

    private void Run(bool encrypt, byte[] key, byte[] nonce, ReadOnlySpan<byte> input, Span<byte> output)
    {
        var c = gcm.Value!;
        c.Init(encrypt, new AeadParameters(new KeyParameter(key), 8 * Tag, nonce));
        int n = c.ProcessBytes(input, output);
        n += c.DoFinal(output[n..]);
        Checks.Require(n == output.Length, "BouncyCastle.Cryptography flow AES-256-GCM");
    }

    /// <inheritdoc/>
    public byte[] Sha256(ReadOnlySpan<byte> msg)
    {
        var d = sha256.Value!;
        d.BlockUpdate(msg);
        byte[] output = new byte[d.GetDigestSize()];
        d.DoFinal(output, 0);
        return output;
    }

    /// <inheritdoc/>
    public byte[] Sign(ReadOnlySpan<byte> msg) => ed.Sign(msg);

    /// <inheritdoc/>
    public bool Verify(ReadOnlySpan<byte> msg, byte[] sig) => ed.Verify(msg, sig);

    /// <inheritdoc/>
    public (byte[] Ciphertext, byte[] Key) Encaps() => kem.Encaps();

    /// <inheritdoc/>
    public byte[] Decaps(byte[] ciphertext) => kem.Decaps(ciphertext);

    /// <inheritdoc/>
    public byte[] SignP256(ReadOnlySpan<byte> msg)
    {
        p256Sign.BlockUpdate(msg);
        return p256Sign.GenerateSignature();
    }

    /// <inheritdoc/>
    public bool VerifyP256(ReadOnlySpan<byte> msg, byte[] sig)
    {
        p256Verify.BlockUpdate(msg);
        return p256Verify.VerifySignature(sig);
    }
}
