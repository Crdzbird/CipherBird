using System.Security.Cryptography;

namespace CipherBirdNet.Tests;

public sealed class KeyDerivationTests : EngineTest
{
    private const ulong FastOps = 1;
    private const ulong FastMemory = 8UL * 1024 * 1024;

    [Fact]
    public void HkdfMatchesRfc5869TestCase1()
    {
        var ikm = Enumerable.Repeat((byte)0x0b, 22).ToArray();
        var salt = Bytes("000102030405060708090a0b0c");
        var info = Bytes("f0f1f2f3f4f5f6f7f8f9");
        var prk = CipherBird.HkdfExtract(ikm, salt);
        Assert.Equal("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5", Hex(prk));
        const string Okm = "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865";
        Assert.Equal(Okm, Hex(CipherBird.HkdfExpand(prk, info, 42)));
        Assert.Equal(Okm, Hex(CipherBird.HkdfDerive(ikm, salt, info, 42)));
    }

    [Fact]
    public void HkdfDefaultsMatchDotNet()
    {
        var ikm = CipherBird.RandomBytes(32);
        Assert.Equal(HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, 32), CipherBird.HkdfDerive(ikm));
        Assert.Throws<ArgumentOutOfRangeException>(() => CipherBird.HkdfDerive(ikm, outputLength: -1));
        Assert.Equal(CipherBirdStatus.Limit, Fails(() => CipherBird.HkdfExpand(ikm, default, 255 * 32 + 1)).Status);
    }

    [Fact]
    public void Argon2idDeriveIsDeterministic()
    {
        var salt = CipherBird.RandomBytes(16);
        var a = CipherBird.Argon2idDerive("correct horse", salt, 32, FastOps, FastMemory);
        Assert.Equal(32, a.Length);
        Assert.Equal(a, CipherBird.Argon2idDerive("correct horse"u8, salt, 32, FastOps, FastMemory));
        Assert.NotEqual(a, CipherBird.Argon2idDerive("correct horse", CipherBird.RandomBytes(16), 32, FastOps, FastMemory));
        Assert.NotEqual(a, CipherBird.Argon2idDerive("correct horse", salt, 32, FastOps + 1, FastMemory));
    }

    [Fact]
    public void Argon2idDeriveChecksItsArguments()
    {
        var salt = CipherBird.RandomBytes(16);
        Assert.Throws<ArgumentException>(() => CipherBird.Argon2idDerive("a\0b", salt, 32, FastOps, FastMemory));
        Assert.Throws<ArgumentOutOfRangeException>(() => CipherBird.Argon2idDerive("pw", salt, -1, FastOps, FastMemory));
        Assert.Equal(CipherBirdStatus.Argument, Fails(() => CipherBird.Argon2idDerive("pw", new byte[8], 32, FastOps, FastMemory)).Status);
        Assert.Throws<CipherBirdException>(() => CipherBird.Argon2idDerive("pw", salt, 32, 0, FastMemory));
        Assert.Throws<CipherBirdException>(() => CipherBird.Argon2idHashStr("pw", FastOps, 1024));
    }

    [Fact]
    public void Argon2idHashStrRoundTrips()
    {
        var phc = CipherBird.Argon2idHashStr("hunter2", FastOps, FastMemory);
        Assert.StartsWith("$argon2id$v=19$m=8192,t=1,", phc);
        Assert.DoesNotContain('\0', phc);
        Assert.True(CipherBird.Argon2idVerifyStr("hunter2", phc));
        Assert.False(CipherBird.Argon2idVerifyStr("hunter3", phc));
        Assert.False(CipherBird.Argon2idVerifyStr("hunter2", "not a phc string"));
        Assert.NotEqual(phc, CipherBird.Argon2idHashStr("hunter2", FastOps, FastMemory));
    }

    [Fact]
    public void Argon2idDefaultsAreInteractive()
    {
        Assert.Equal(2UL, CipherBird.Argon2idDefaultOps);
        Assert.Equal(64UL * 1024 * 1024, CipherBird.Argon2idDefaultMemory);
        Assert.Equal(16, CipherBird.Argon2idDerive("pw", CipherBird.RandomBytes(16), 16).Length);
    }
}
