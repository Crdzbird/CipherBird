namespace CipherBirdNet.Tests;

public sealed class ModelTests : EngineTest
{
    [Fact]
    public void KeyPairDeconstructsAndWipesOnlyTheSecret()
    {
        var pair = CipherBird.Ed25519Keygen();
        var (publicKey, secretKey) = pair;
        Assert.Same(pair.PublicKey, publicKey);
        Assert.Same(pair.SecretKey, secretKey);
        var publicCopy = (byte[])publicKey.Clone();
        pair.Dispose();
        Assert.All(secretKey, b => Assert.Equal(0, b));
        Assert.Equal(publicCopy, pair.PublicKey);
        pair.Wipe();
        Assert.Throws<ArgumentNullException>(() => new KeyPair(null!, Array.Empty<byte>()));
    }

    [Fact]
    public void EncapsulationDeconstructsAndWipesTheSharedSecret()
    {
        var (publicKey, _) = CipherBird.HybridKemKeygen();
        var sent = CipherBird.HybridKemEncapsulate(publicKey);
        var (ciphertext, sharedSecret) = sent;
        Assert.Same(sent.Ciphertext, ciphertext);
        sent.Dispose();
        Assert.All(sharedSecret, b => Assert.Equal(0, b));
        Assert.Throws<ArgumentNullException>(() => new Encapsulation(Array.Empty<byte>(), null!));
    }

    [Fact]
    public void SecretBytesWipesAndThenRefuses()
    {
        var raw = CipherBird.RandomBytes(32);
        var secret = SecretBytes.Take(raw);
        Assert.Same(raw, secret.Bytes);
        Assert.Equal(32, secret.AsSpan().Length);
        Assert.False(secret.IsWiped);
        secret.Dispose();
        Assert.True(secret.IsWiped);
        Assert.All(raw, b => Assert.Equal(0, b));
        Assert.Equal(32, secret.Length);
        Assert.Throws<ObjectDisposedException>(() => secret.Bytes);
        Assert.Throws<ObjectDisposedException>(() => secret.AsSpan().Length);
        secret.Wipe();
    }

    [Fact]
    public void SecretBytesCopyLeavesTheOriginal()
    {
        var raw = CipherBird.RandomBytes(16);
        using var secret = SecretBytes.Copy(raw);
        Assert.NotSame(raw, secret.Bytes);
        secret.Wipe();
        Assert.Contains(raw, b => b != 0);
        Assert.Throws<ArgumentNullException>(() => SecretBytes.Take(null!));
    }

    [Fact]
    public void LevelsMatchTheCConstants()
    {
        Assert.Equal(new[] { 0, 1, 2 }, Enum.GetValues<MlKemLevel>().Select(l => (int)l));
        Assert.Equal(new[] { 0, 1, 2 }, Enum.GetValues<MlDsaLevel>().Select(l => (int)l));
        Assert.Equal(new[] { 0, 1, 2, 3 }, Enum.GetValues<FecScheme>().Select(l => (int)l));
    }
}
