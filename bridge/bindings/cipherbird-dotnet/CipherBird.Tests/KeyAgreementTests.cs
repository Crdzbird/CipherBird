namespace CipherBirdNet.Tests;

public sealed class KeyAgreementTests : EngineTest
{
    [Fact]
    public void X25519BothSidesAgree()
    {
        using var alice = CipherBird.X25519Keygen();
        using var bob = CipherBird.X25519Keygen();
        Assert.Equal(32, alice.PublicKey.Length);
        var shared = CipherBird.X25519SharedSecret(alice.SecretKey, bob.PublicKey);
        Assert.Equal(shared, CipherBird.X25519SharedSecret(bob.SecretKey, alice.PublicKey));
        Assert.Equal(32, shared.Length);
    }

    [Fact]
    public void X25519RefusesBadKeys()
    {
        using var pair = CipherBird.X25519Keygen();
        Assert.Equal(CipherBirdStatus.Argument, Fails(() => CipherBird.X25519SharedSecret(pair.SecretKey, new byte[31])).Status);
        Assert.Equal(CipherBirdStatus.Format, Fails(() => CipherBird.X25519SharedSecret(pair.SecretKey, new byte[32])).Status);
    }

    [Theory]
    [InlineData(MlKemLevel.Level512, 800, 768)]
    [InlineData(MlKemLevel.Level768, 1184, 1088)]
    [InlineData(MlKemLevel.Level1024, 1568, 1568)]
    public void MlKemAgreesAtEveryLevel(MlKemLevel level, int publicKeyLength, int ciphertextLength)
    {
        using var pair = CipherBird.MlKemKeygen(level);
        Assert.Equal(publicKeyLength, pair.PublicKey.Length);
        using var sent = CipherBird.MlKemEncapsulate(pair.PublicKey, level);
        Assert.Equal(ciphertextLength, sent.Ciphertext.Length);
        Assert.Equal(32, sent.SharedSecret.Length);
        Assert.Equal(sent.SharedSecret, CipherBird.MlKemDecapsulate(sent.Ciphertext, pair.SecretKey, level));
    }

    [Fact]
    public void MlKemImplicitRejectionAndSizeChecks()
    {
        using var pair = CipherBird.MlKemKeygen();
        var (ciphertext, sharedSecret) = CipherBird.MlKemEncapsulate(pair.PublicKey);
        ciphertext[0] ^= 1;
        Assert.NotEqual(sharedSecret, CipherBird.MlKemDecapsulate(ciphertext, pair.SecretKey));
        Assert.Equal(CipherBirdStatus.Argument, Fails(() => CipherBird.MlKemEncapsulate(pair.PublicKey, MlKemLevel.Level1024)).Status);
        Assert.Equal(CipherBirdStatus.Argument, Fails(() => CipherBird.MlKemDecapsulate(ciphertext[..10], pair.SecretKey)).Status);
    }

    [Fact]
    public void HybridKemAgrees()
    {
        var (publicKey, secretKey) = CipherBird.HybridKemKeygen();
        Assert.Equal(32 + 1184, publicKey.Length);
        var (ciphertext, sharedSecret) = CipherBird.HybridKemEncapsulate(publicKey);
        Assert.Equal(32 + 1088, ciphertext.Length);
        Assert.Equal(sharedSecret, CipherBird.HybridKemDecapsulate(ciphertext, secretKey));
        Assert.Equal(CipherBirdStatus.Argument, Fails(() => CipherBird.HybridKemEncapsulate(publicKey[..100])).Status);
        Assert.Equal(CipherBirdStatus.Argument, Fails(() => CipherBird.HybridKemDecapsulate(ciphertext[..100], secretKey)).Status);
    }
}
