namespace CipherBirdNet.Tests;

public sealed class SignatureTests : EngineTest
{
    private static readonly byte[] Message = "signed words"u8.ToArray();

    [Fact]
    public void Ed25519MatchesRfc8032Test1()
    {
        using var pair = CipherBird.Ed25519KeygenFromSeed(Bytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"));
        Assert.Equal("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", Hex(pair.PublicKey));
        Assert.Equal(64, pair.SecretKey.Length);
        var signature = CipherBird.Ed25519Sign(ReadOnlySpan<byte>.Empty, pair.SecretKey);
        Assert.Equal("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
                     Hex(signature));
        Assert.True(CipherBird.Ed25519Verify(ReadOnlySpan<byte>.Empty, signature, pair.PublicKey));
    }

    [Fact]
    public void Ed25519RejectsWhatDoesNotHold()
    {
        var (publicKey, secretKey) = CipherBird.Ed25519Keygen();
        var signature = CipherBird.Ed25519Sign(Message, secretKey);
        Assert.True(CipherBird.Ed25519Verify(Message, signature, publicKey));
        var bad = (byte[])signature.Clone();
        bad[0] ^= 1;
        Assert.False(CipherBird.Ed25519Verify(Message, bad, publicKey));
        Assert.False(CipherBird.Ed25519Verify("other"u8, signature, publicKey));
        Assert.False(CipherBird.Ed25519Verify(Message, signature, new byte[31]));
        Assert.Equal(CipherBirdStatus.Argument, Fails(() => CipherBird.Ed25519Sign(Message, new byte[10])).Status);
        Assert.Equal(CipherBirdStatus.Argument, Fails(() => CipherBird.Ed25519KeygenFromSeed(new byte[31])).Status);
    }

    [Theory]
    [InlineData(MlDsaLevel.Level44, 1312, 2420)]
    [InlineData(MlDsaLevel.Level65, 1952, 3309)]
    [InlineData(MlDsaLevel.Level87, 2592, 4627)]
    public void MlDsaSignsAndVerifiesAtEveryLevel(MlDsaLevel level, int publicKeyLength, int signatureLength)
    {
        using var pair = CipherBird.MlDsaKeygen(level);
        Assert.Equal(publicKeyLength, pair.PublicKey.Length);
        var signature = CipherBird.MlDsaSign(Message, pair.SecretKey, level);
        Assert.Equal(signatureLength, signature.Length);
        Assert.True(CipherBird.MlDsaVerify(Message, signature, pair.PublicKey, level));
        Assert.False(CipherBird.MlDsaVerify("other"u8, signature, pair.PublicKey, level));
        Assert.False(CipherBird.MlDsaVerify(Message, signature[..100], pair.PublicKey, level));
    }

    [Fact]
    public void MlDsaDefaultsToLevel65()
    {
        using var pair = CipherBird.MlDsaKeygen();
        Assert.True(CipherBird.MlDsaVerify(Message, CipherBird.MlDsaSign(Message, pair.SecretKey), pair.PublicKey, MlDsaLevel.Level65));
        Assert.Equal(CipherBirdStatus.Argument,
                     Fails(() => CipherBird.MlDsaSign(Message, pair.SecretKey, MlDsaLevel.Level87)).Status);
    }

    [Fact]
    public void HybridSignatureNeedsBothHalves()
    {
        var (publicKey, secretKey) = CipherBird.HybridSigKeygen();
        var signature = CipherBird.HybridSigSign(Message, secretKey);
        Assert.Equal(32 + 1952, publicKey.Length);
        Assert.Equal(64 + 3309, signature.Length);
        Assert.True(CipherBird.HybridSigVerify(Message, signature, publicKey));
        var classicalBroken = (byte[])signature.Clone();
        classicalBroken[0] ^= 1;
        Assert.False(CipherBird.HybridSigVerify(Message, classicalBroken, publicKey));
        var quantumBroken = (byte[])signature.Clone();
        quantumBroken[^1] ^= 1;
        Assert.False(CipherBird.HybridSigVerify(Message, quantumBroken, publicKey));
        Assert.False(CipherBird.HybridSigVerify(Message, signature[..10], publicKey));
    }
}
