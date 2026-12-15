namespace CipherBirdNet.Tests;

public sealed class RandomTests : EngineTest
{
    [Fact]
    public void RandomBytesHasTheLengthAskedFor()
    {
        Assert.Equal(32, CipherBird.RandomBytes(32).Length);
        Assert.Empty(CipherBird.RandomBytes(0));
        Assert.NotEqual(CipherBird.RandomBytes(32), CipherBird.RandomBytes(32));
    }

    [Fact]
    public void RandomBytesRefusesANegativeLength()
        => Assert.Throws<ArgumentOutOfRangeException>(() => CipherBird.RandomBytes(-1));

    [Fact]
    public void SecureEqualComparesContent()
    {
        var a = CipherBird.RandomBytes(32);
        Assert.True(CipherBird.SecureEqual(a, (byte[])a.Clone()));
        var b = (byte[])a.Clone();
        b[31] ^= 1;
        Assert.False(CipherBird.SecureEqual(a, b));
        Assert.False(CipherBird.SecureEqual(a, a.AsSpan(0, 31)));
    }
}
