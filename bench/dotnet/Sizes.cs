namespace CipherBirdBench;

/// <summary>The message sizes of bench/README.md, in bytes.</summary>
public static class Sizes
{
    /// <summary>sha256, and every AEAD encryption.</summary>
    public static readonly int[] SmallToLarge = [64, 1024, 1048576];

    /// <summary>sha512, blake2b-256 and blake3-256.</summary>
    public static readonly int[] KibAndMib = [1024, 1048576];

    /// <summary>aes256gcm-open.</summary>
    public const int Mib = 1048576;

    /// <summary>The HMAC message.</summary>
    public const int Kib = 1024;

    /// <summary>The message every signature covers.</summary>
    public const int Signed = 64;

    /// <summary>Argon2id output length; also the secp256k1 digest length.</summary>
    public const int Key = 32;
}
