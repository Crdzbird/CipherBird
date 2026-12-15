using System.Security.Cryptography;

namespace CipherBirdNet.Tests;

public sealed class P256Tests : EngineTest
{
    private static readonly byte[] Message = "es256 payload"u8.ToArray();

    private static byte[] Uncompressed(ECParameters p) => new byte[] { 0x04 }.Concat(p.Q.X!).Concat(p.Q.Y!).ToArray();

    [Fact]
    public void IsAvailableWithDeterministicNonces()
    {
        Assert.True(CipherBird.P256Available());
        Assert.True(CipherBird.P256DeterministicNonces());
        using var pair = CipherBird.P256GenerateKey();
        Assert.Equal(CipherBird.P256Sign(pair.SecretKey, Message), CipherBird.P256Sign(pair.SecretKey, Message));
    }

    [Fact]
    public void KeysHaveTheDocumentedShape()
    {
        using var pair = CipherBird.P256GenerateKey();
        Assert.Equal(32, pair.SecretKey.Length);
        Assert.Equal(65, pair.PublicKey.Length);
        Assert.Equal(0x04, pair.PublicKey[0]);
        Assert.Equal(pair.PublicKey, CipherBird.P256PublicKey(pair.SecretKey));
        Assert.Equal(CipherBirdStatus.Argument, Fails(() => CipherBird.P256PublicKey(new byte[32])).Status);
    }

    [Fact]
    public void SignaturesInteroperateWithDotNetEcdsa()
    {
        using var pair = CipherBird.P256GenerateKey();
        var signature = CipherBird.P256Sign(pair.SecretKey, Message);
        Assert.Equal(64, signature.Length);
        using var dotnet = ECDsa.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            D = pair.SecretKey,
            Q = new ECPoint { X = pair.PublicKey[1..33], Y = pair.PublicKey[33..] },
        });
        Assert.True(dotnet.VerifyData(Message, signature, HashAlgorithmName.SHA256));
        var fromDotNet = dotnet.SignData(Message, HashAlgorithmName.SHA256);
        Assert.True(CipherBird.P256Verify(pair.PublicKey, Message, fromDotNet));
        Assert.False(CipherBird.P256Verify(pair.PublicKey, "other"u8, fromDotNet));
        Assert.False(CipherBird.P256Verify(pair.PublicKey, Message, fromDotNet[..63]));
        Assert.False(CipherBird.P256Verify(pair.PublicKey[..64], Message, fromDotNet));
    }

    [Fact]
    public void ImportsPkcs8FromDerAndPem()
    {
        using var dotnet = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var expected = Uncompressed(dotnet.ExportParameters(false));
        using var fromDer = CipherBird.P256PrivateKeyFromPkcs8(dotnet.ExportPkcs8PrivateKey());
        Assert.Equal(expected, fromDer.PublicKey);
        Assert.Equal(32, fromDer.SecretKey.Length);
        using var fromPem = CipherBird.P256PrivateKeyFromPem(dotnet.ExportPkcs8PrivateKeyPem());
        Assert.Equal(fromDer.SecretKey, fromPem.SecretKey);
        Assert.True(dotnet.VerifyData(Message, CipherBird.P256Sign(fromPem.SecretKey, Message), HashAlgorithmName.SHA256));
    }

    [Fact]
    public void RefusesOtherKeyFormats()
    {
        using var dotnet = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        Assert.Equal(CipherBirdStatus.Format, Fails(() => CipherBird.P256PrivateKeyFromPkcs8(dotnet.ExportPkcs8PrivateKey())).Status);
        Assert.Equal(CipherBirdStatus.Failed, Fails(() => CipherBird.P256PrivateKeyFromPem(dotnet.ExportECPrivateKeyPem())).Status);
        Assert.Equal(CipherBirdStatus.Format, Fails(() => CipherBird.P256PrivateKeyFromPkcs8(new byte[10])).Status);
    }
}
