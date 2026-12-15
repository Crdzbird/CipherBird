namespace CipherBirdNet.Tests;

public sealed class ErrorTests : EngineTest
{
    [Fact]
    public void StatusNamesMatchTheCConstants()
    {
        Assert.Equal("CIPHERBIRD_OK", CipherBirdException.NameOf(CipherBirdStatus.Ok));
        Assert.Equal("CIPHERBIRD_E_NOMEM", CipherBirdException.NameOf(CipherBirdStatus.NoMemory));
        Assert.Equal("CIPHERBIRD_E_INTERNAL", CipherBirdException.NameOf(CipherBirdStatus.Internal));
        Assert.Equal("CIPHERBIRD_E_UNKNOWN", CipherBirdException.NameOf((CipherBirdStatus)99));
        Assert.Equal(Enumerable.Range(0, 12), Enum.GetValues<CipherBirdStatus>().Select(s => (int)s));
    }

    [Fact]
    public void MessagesArePlainAscii()
    {
        var e = new CipherBirdException(CipherBirdStatus.Format, "bad\u00e9\nline");
        Assert.Equal("bad??line", e.Message);
        Assert.Equal("cipherbird: CIPHERBIRD_E_VERIFY", new CipherBirdException(CipherBirdStatus.Verify, "").Message);
        Assert.Equal(CipherBirdStatus.Failed, new CipherBirdException("plain").Status);
    }

    [Fact]
    public void EngineMessagesCarryTheirStatus()
    {
        var key = CipherBird.RandomBytes(32);
        var sealedBytes = CipherBird.XChaCha20Encrypt("attack at dawn"u8, key);
        sealedBytes[^1] ^= 1;
        var e = Fails(() => CipherBird.XChaCha20Decrypt(sealedBytes, key));
        Assert.Equal(CipherBirdStatus.Verify, e.Status);
        Assert.Equal("CIPHERBIRD_E_VERIFY", e.StatusName);
        Assert.All(e.Message, c => Assert.InRange(c, ' ', '~'));
    }

    [Fact]
    public void EachThreadSeesItsOwnError()
    {
        var key = CipherBird.RandomBytes(32);
        var sealedBytes = CipherBird.XChaCha20Encrypt("x"u8, key);
        sealedBytes[^1] ^= 1;
        var statuses = new CipherBirdStatus[8];
        var threads = Enumerable.Range(0, statuses.Length).Select(i => new Thread(() =>
        {
            Action failing = i % 2 == 0
                ? () => CipherBird.XChaCha20Decrypt(sealedBytes, key)
                : () => CipherBird.XChaCha20Encrypt("x"u8, new byte[1]);
            for (var n = 0; n < 50; n++) statuses[i] = Assert.Throws<CipherBirdException>(failing).Status;
        })).ToArray();
        foreach (var t in threads) t.Start();
        foreach (var t in threads) t.Join();
        for (var i = 0; i < statuses.Length; i++)
            Assert.Equal(i % 2 == 0 ? CipherBirdStatus.Verify : CipherBirdStatus.Argument, statuses[i]);
    }
}
