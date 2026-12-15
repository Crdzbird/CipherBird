namespace CipherBirdNet.Tests;

public sealed class MediaTests : EngineTest
{
    [Fact]
    public void KeyFromFileIsReproducible()
    {
        using var dir = new TempDirectory();
        var path = dir.File("key.ppm");
        File.WriteAllBytes(path, NoisePpm(96, 96, 0x5EED));
        var key = CipherBird.KeyFromFileDeterministic(path);
        Assert.Equal(32, key.Length);
        Assert.Equal(key, CipherBird.KeyFromFileDeterministic(path));
        var other = dir.File("other.ppm");
        File.WriteAllBytes(other, NoisePpm(96, 96, 0xBEEF));
        Assert.NotEqual(key, CipherBird.KeyFromFileDeterministic(other));
    }

    [Fact]
    public void KeyFromAMissingFileIsAnIoError()
        => Assert.Equal(CipherBirdStatus.Io, Fails(() => CipherBird.KeyFromFileDeterministic("/nonexistent/cipherbird/key.ppm")).Status);

    [Fact]
    public void StegoRoundTrips()
    {
        using var dir = new TempDirectory();
        var cover = dir.File("cover.ppm");
        var carrier = dir.File("carrier.ppm");
        File.WriteAllBytes(cover, NoisePpm(128, 128, 0x0FF1CE));
        CipherBird.StegoEmbed(cover, "hidden"u8, carrier);
        Assert.Equal("hidden"u8.ToArray(), CipherBird.StegoExtract(carrier));
        Assert.Equal(CipherBirdStatus.Io, Fails(() => CipherBird.StegoExtract(dir.File("missing.ppm"))).Status);
        Assert.Throws<CipherBirdException>(() => CipherBird.StegoExtract(cover));
    }

    [Fact]
    public void StegoRefusesAPayloadThatDoesNotFit()
    {
        using var dir = new TempDirectory();
        var cover = dir.File("tiny.ppm");
        File.WriteAllBytes(cover, NoisePpm(8, 8, 7));
        Assert.Equal(CipherBirdStatus.Limit, Fails(() => CipherBird.StegoEmbed(cover, new byte[4096], dir.File("out.ppm"))).Status);
    }

    [Theory]
    [InlineData(FecScheme.Repetition3)]
    [InlineData(FecScheme.Repetition5)]
    [InlineData(FecScheme.Hamming74)]
    public void FecCorrectsABitFlip(FecScheme scheme)
    {
        var data = CipherBird.RandomBytes(100);
        var encoded = CipherBird.FecEncode(data, scheme);
        Assert.True(encoded.Length > data.Length);
        encoded[encoded.Length / 2] ^= 1;
        Assert.Equal(data, CipherBird.FecDecode(encoded, scheme, data.Length));
    }

    [Fact]
    public void FecChecksItsArguments()
    {
        Assert.Equal(CipherBirdStatus.Argument, Fails(() => CipherBird.FecEncode("data"u8, (FecScheme)99)).Status);
        Assert.Throws<ArgumentOutOfRangeException>(() => CipherBird.FecDecode("data"u8, FecScheme.Repetition3, -1));
        Assert.Equal("data"u8.ToArray(), CipherBird.FecDecode(CipherBird.FecEncode("data"u8, FecScheme.None), FecScheme.None, 4));
    }
}
