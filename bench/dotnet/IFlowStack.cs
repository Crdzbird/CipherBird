namespace CipherBirdBench;

/// <summary>
/// What the flow-* operations need from a library, or from libraries an
/// application combines. Every call returns a fresh array. Derive, Seal, Open,
/// Sha256, Sign and Verify may be called by several threads at once.
/// </summary>
public interface IFlowStack
{
    /// <summary>32 bytes from Argon2id with t=3, m=65536 KiB, p=1.</summary>
    byte[] Derive(byte[] password, byte[] salt);

    /// <summary>AES-256-GCM under a random nonce: nonce, ciphertext, tag.</summary>
    byte[] Seal(byte[] key, ReadOnlySpan<byte> msg);

    /// <summary>The plaintext of what <see cref="Seal"/> returned; throws when it was altered.</summary>
    byte[] Open(byte[] key, ReadOnlySpan<byte> sealedMsg);

    /// <summary>The SHA-256 digest.</summary>
    byte[] Sha256(ReadOnlySpan<byte> msg);

    /// <summary>An Ed25519 signature under the stack's key.</summary>
    byte[] Sign(ReadOnlySpan<byte> msg);

    /// <summary>True when <paramref name="sig"/> is the stack's Ed25519 signature of <paramref name="msg"/>.</summary>
    bool Verify(ReadOnlySpan<byte> msg, byte[] sig);

    /// <summary>A fresh 32-byte key for the stack's X25519 and ML-KEM-768 public key, and its ciphertext.</summary>
    (byte[] Ciphertext, byte[] Key) Encaps();

    /// <summary>The key in <paramref name="ciphertext"/>.</summary>
    byte[] Decaps(byte[] ciphertext);

    /// <summary>False when the library has no P-256; flow-token-es256 is then left out.</summary>
    bool HasP256 => true;

    /// <summary>An ES256 signature, r and s of 32 bytes each, under the stack's key.</summary>
    byte[] SignP256(ReadOnlySpan<byte> msg);

    /// <summary>True when <paramref name="sig"/> is the stack's ES256 signature of <paramref name="msg"/>.</summary>
    bool VerifyP256(ReadOnlySpan<byte> msg, byte[] sig);
}
