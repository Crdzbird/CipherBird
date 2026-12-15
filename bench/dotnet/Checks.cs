namespace CipherBirdBench;

/// <summary>The correctness checks every library passes before anything is timed.</summary>
public static class Checks
{
    /// <summary>SHA-256 of "abc" (FIPS 180-2, appendix B.1).</summary>
    public const string Sha256Abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    /// <summary>BLAKE3 of "abc" with a 32-byte output (the BLAKE3 reference test vectors).</summary>
    public const string Blake3Abc = "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85";

    /// <summary>BLAKE2b of "abc" with a 32-byte output (RFC 7693 parameters, unkeyed).</summary>
    public const string Blake2b256Abc = "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319";

    /// <summary>The ASCII passphrase every Argon2id run derives from.</summary>
    public const string Password = "correct horse battery staple";

    /// <summary>The input whose SHA-256 is <see cref="Sha256Abc"/>.</summary>
    public static readonly byte[] Abc = "abc"u8.ToArray();

    /// <summary>Aborts the run with <paramref name="what"/> unless <paramref name="ok"/>.</summary>
    public static void Require(bool ok, string what)
    {
        if (!ok)
        {
            throw new InvalidOperationException("correctness check failed: " + what);
        }
    }

    /// <summary>Aborts unless <paramref name="digest"/> is <paramref name="expected"/>, a known answer for "abc".</summary>
    public static void KnownAnswer(byte[] digest, string expected, string what)
        => Require(Convert.ToHexString(digest).ToLowerInvariant() == expected, what + "(\"abc\")");
}
