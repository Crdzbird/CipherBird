namespace CipherBirdNet.Tests;

public sealed class AeadTests : EngineTest
{
    public delegate byte[] Cipher(ReadOnlySpan<byte> input, ReadOnlySpan<byte> key, ReadOnlySpan<byte> aad);

    public static TheoryData<string, int> Ciphers => new()
    {
        { "xchacha20", 40 },
        { "aes256gcm", 28 },
        { "committing", -1 },
        { "molecular", -1 },
    };

    private static (Cipher Seal, Cipher Open) Pick(string name) => name switch
    {
        "xchacha20" => (CipherBird.XChaCha20Encrypt, CipherBird.XChaCha20Decrypt),
        "aes256gcm" => (CipherBird.Aes256GcmEncrypt, CipherBird.Aes256GcmDecrypt),
        "committing" => (CipherBird.CommittingEncrypt, CipherBird.CommittingDecrypt),
        _ => (CipherBird.MolecularSealWithKey, CipherBird.MolecularOpenWithKey),
    };

    [Theory]
    [MemberData(nameof(Ciphers))]
    public void RoundTripsWithAndWithoutAad(string name, int overhead)
    {
        var (seal, open) = Pick(name);
        var key = CipherBird.RandomBytes(32);
        var sealedBytes = seal("attack at dawn"u8, key, default);
        Assert.Equal("attack at dawn"u8.ToArray(), open(sealedBytes, key, default));
        if (overhead >= 0) Assert.Equal(14 + overhead, sealedBytes.Length);
        var withAad = seal("attack at dawn"u8, key, "header"u8);
        Assert.Equal("attack at dawn"u8.ToArray(), open(withAad, key, "header"u8));
        Assert.Empty(open(seal(ReadOnlySpan<byte>.Empty, key, default), key, default));
    }

    [Theory]
    [MemberData(nameof(Ciphers))]
    public void FailsClosedWithVerify(string name, int overhead)
    {
        _ = overhead;
        var (seal, open) = Pick(name);
        var key = CipherBird.RandomBytes(32);
        var sealedBytes = seal("attack at dawn"u8, key, "aad"u8);
        var tampered = (byte[])sealedBytes.Clone();
        tampered[^1] ^= 1;
        Assert.Equal(CipherBirdStatus.Verify, Fails(() => open(tampered, key, "aad"u8)).Status);
        Assert.Equal(CipherBirdStatus.Verify, Fails(() => open(sealedBytes, key, "other"u8)).Status);
        Assert.Equal(CipherBirdStatus.Verify, Fails(() => open(sealedBytes, CipherBird.RandomBytes(32), "aad"u8)).Status);
    }

    [Theory]
    [MemberData(nameof(Ciphers))]
    public void RefusesAKeyOfTheWrongSize(string name, int overhead)
    {
        _ = overhead;
        var (seal, _) = Pick(name);
        var e = Fails(() => seal("x"u8, new byte[31], default));
        Assert.Equal(CipherBirdStatus.Argument, e.Status);
        Assert.Equal("CIPHERBIRD_E_ARGUMENT", e.StatusName);
        Assert.NotEmpty(e.Message);
    }

    [Fact]
    public void Aes256GcmIsAvailableOnTheAttestedEngine() => Assert.True(CipherBird.Aes256GcmAvailable());

    [Fact]
    public void SealingTwiceGivesDifferentCiphertexts()
    {
        var key = CipherBird.RandomBytes(32);
        Assert.NotEqual(CipherBird.XChaCha20Encrypt("same"u8, key), CipherBird.XChaCha20Encrypt("same"u8, key));
    }

    [Fact]
    public void MolecularRefusesForeignBytes()
    {
        var status = Fails(() => CipherBird.MolecularOpenWithKey(new byte[64], CipherBird.RandomBytes(32))).Status;
        Assert.Equal(CipherBirdStatus.Format, status);
    }
}
