namespace CipherBirdNet.Tests;

public sealed class BlsTests : EngineTest
{
    [Fact]
    public void SignsAndVerifies()
    {
        using var pair = CipherBird.BlsKeygen();
        Assert.Equal(32, pair.SecretKey.Length);
        Assert.Equal(48, pair.PublicKey.Length);
        var signature = CipherBird.BlsSign("vote"u8, pair.SecretKey);
        Assert.Equal(96, signature.Length);
        Assert.True(CipherBird.BlsVerify("vote"u8, signature, pair.PublicKey));
        Assert.False(CipherBird.BlsVerify("veto"u8, signature, pair.PublicKey));
        Assert.False(CipherBird.BlsVerify("vote"u8, signature[..95], pair.PublicKey));
    }

    [Fact]
    public void KeygenFromIkmIsDeterministic()
    {
        var ikm = CipherBird.RandomBytes(32);
        using var a = CipherBird.BlsKeygenFromIkm(ikm);
        using var b = CipherBird.BlsKeygenFromIkm(ikm);
        Assert.Equal(a.PublicKey, b.PublicKey);
        Assert.Equal(CipherBirdStatus.Argument, Fails(() => CipherBird.BlsKeygenFromIkm(new byte[31])).Status);
    }

    [Fact]
    public void AggregatesSignaturesOverDistinctMessages()
    {
        var pairs = Enumerable.Range(0, 3).Select(_ => CipherBird.BlsKeygen()).ToArray();
        var messages = new[] { "m0"u8.ToArray(), "m1"u8.ToArray(), "m2"u8.ToArray() };
        var signatures = pairs.Select((p, i) => CipherBird.BlsSign(messages[i], p.SecretKey)).ToArray();
        var aggregate = CipherBird.BlsAggregate(signatures);
        Assert.Equal(96, aggregate.Length);
        var publicKeys = pairs.Select(p => p.PublicKey).ToArray();
        Assert.True(CipherBird.BlsAggregateVerify(messages, publicKeys, aggregate));
        Assert.False(CipherBird.BlsAggregateVerify(messages, publicKeys.Reverse().ToArray(), aggregate));
        Assert.False(CipherBird.BlsAggregateVerify(messages[..2], publicKeys[..2], aggregate));
    }

    [Fact]
    public void AggregationChecksItsArguments()
    {
        Assert.Throws<ArgumentException>(() => CipherBird.BlsAggregateVerify(new[] { new byte[1] }, Array.Empty<byte[]>(), new byte[96]));
        Assert.Throws<ArgumentException>(() => CipherBird.BlsAggregate(new byte[][] { null! }));
        Assert.Throws<ArgumentNullException>(() => CipherBird.BlsAggregate(null!));
        Assert.Equal(CipherBirdStatus.Argument, Fails(() => CipherBird.BlsAggregate(Array.Empty<byte[]>())).Status);
    }
}
