using System.Security.Cryptography;

namespace CipherBirdNet.Tests;

public sealed class HashingTests : EngineTest
{
    private static readonly byte[] Abc = "abc"u8.ToArray();

    [Fact]
    public void Sha256MatchesFips180Vector()
        => Assert.Equal("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", Hex(CipherBird.Sha256("abc"u8)));

    [Fact]
    public void Sha512MatchesDotNet()
    {
        var message = CipherBird.RandomBytes(1000);
        Assert.Equal(SHA512.HashData(message), CipherBird.Sha512(message));
        Assert.Equal(SHA512.HashData(Array.Empty<byte>()), CipherBird.Sha512(ReadOnlySpan<byte>.Empty));
    }

    [Fact]
    public void Blake2bMatchesRfc7693Vector()
        => Assert.Equal(
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
            Hex(CipherBird.Blake2b(Abc)));

    [Fact]
    public void Blake2bKeyedDiffersAndChecksKeySize()
    {
        var key = CipherBird.RandomBytes(32);
        Assert.NotEqual(CipherBird.Blake2b(Abc), CipherBird.Blake2b(Abc, key));
        Assert.Equal(64, CipherBird.Blake2b(Abc, key).Length);
        Assert.Equal(CipherBirdStatus.Argument, Fails(() => CipherBird.Blake2b(Abc, new byte[8])).Status);
    }

    [Fact]
    public void Blake3MatchesOfficialVector()
    {
        Assert.Equal("af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262", Hex(CipherBird.Blake3(ReadOnlySpan<byte>.Empty)));
        var longer = CipherBird.Blake3(Abc, 64);
        Assert.Equal(64, longer.Length);
        Assert.Equal(CipherBird.Blake3(Abc), longer[..32]);
        Assert.Throws<ArgumentOutOfRangeException>(() => CipherBird.Blake3(Abc, -1));
    }

    [Fact]
    public void Blake3KeyedNeedsA32ByteKey()
    {
        var key = CipherBird.RandomBytes(32);
        Assert.Equal(32, CipherBird.Blake3Keyed(Abc, key).Length);
        Assert.Equal(16, CipherBird.Blake3Keyed(Abc, key, 16).Length);
        Assert.NotEqual(CipherBird.Blake3(Abc), CipherBird.Blake3Keyed(Abc, key));
        Assert.Equal(CipherBirdStatus.Argument, Fails(() => CipherBird.Blake3Keyed(Abc, new byte[31])).Status);
    }

    [Fact]
    public void Blake3DeriveKeySeparatesContexts()
    {
        var ikm = CipherBird.RandomBytes(32);
        var a = CipherBird.Blake3DeriveKey("cipherbird tests 2026 a", ikm);
        Assert.Equal(a, CipherBird.Blake3DeriveKey("cipherbird tests 2026 a", ikm));
        Assert.NotEqual(a, CipherBird.Blake3DeriveKey("cipherbird tests 2026 b", ikm));
        Assert.Equal(48, CipherBird.Blake3DeriveKey("cipherbird tests 2026 a", ikm, 48).Length);
    }

    [Fact]
    public void HmacSha256MatchesDotNetAndVerifies()
    {
        var key = CipherBird.RandomBytes(32);
        var mac = CipherBird.HmacSha256(Abc, key);
        Assert.Equal(HMACSHA256.HashData(key, Abc), mac);
        Assert.True(CipherBird.HmacSha256Verify(Abc, mac, key));
        mac[0] ^= 1;
        Assert.False(CipherBird.HmacSha256Verify(Abc, mac, key));
        Assert.False(CipherBird.HmacSha256Verify(Abc, mac.AsSpan(0, 16), key));
    }

    [Fact]
    public void HmacSha256RefusesAShortKey()
        => Assert.Equal(CipherBirdStatus.Format, Fails(() => CipherBird.HmacSha256(Abc, new byte[16])).Status);

    [Fact]
    public void HmacSha512MatchesDotNetAndVerifies()
    {
        var key = CipherBird.RandomBytes(64);
        var mac = CipherBird.HmacSha512(Abc, key);
        Assert.Equal(HMACSHA512.HashData(key, Abc), mac);
        Assert.True(CipherBird.HmacSha512Verify(Abc, mac, key));
        Assert.False(CipherBird.HmacSha512Verify("abd"u8, mac, key));
    }
}
