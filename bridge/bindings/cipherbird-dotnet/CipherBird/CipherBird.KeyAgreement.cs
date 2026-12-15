using CipherBirdNet.Native;

namespace CipherBirdNet;

public static partial class CipherBird
{
    /// <summary>A fresh X25519 key-agreement key pair.</summary>
    /// <returns>Public key and secret key, 32 bytes each.</returns>
    public static KeyPair X25519Keygen() => Interop.TakePair(NativeMethods.cipherbird_x25519_keygen(out var kp), kp);

    /// <summary>
    /// The X25519 shared secret of our secret key and their public key; both
    /// sides compute the same value. Pass it through <see cref="HkdfDerive"/>
    /// before using it as a key.
    /// </summary>
    /// <param name="secretKey">Our 32-byte secret key.</param>
    /// <param name="publicKey">Their 32-byte public key.</param>
    /// <returns>The 32-byte shared secret.</returns>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Argument"/> for a key that is not 32 bytes; <see cref="CipherBirdStatus.Format"/> for a low-order public key such as all zeros.</exception>
    public static unsafe byte[] X25519SharedSecret(ReadOnlySpan<byte> secretKey, ReadOnlySpan<byte> publicKey)
    {
        fixed (byte* sk = secretKey)
        fixed (byte* pk = publicKey)
            return Interop.Take(NativeMethods.cipherbird_x25519_shared_secret(
                sk, (nuint)secretKey.Length, pk, (nuint)publicKey.Length, out var o), o);
    }

    /// <summary>A fresh ML-KEM (FIPS 203) post-quantum key-encapsulation key pair.</summary>
    /// <param name="level">The parameter set; ML-KEM-768 by default.</param>
    /// <returns>The key pair.</returns>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Unavailable"/> when the engine lacks the post-quantum family.</exception>
    public static KeyPair MlKemKeygen(MlKemLevel level = MlKemLevel.Level768)
        => Interop.TakePair(NativeMethods.cipherbird_ml_kem_keygen((int)level, out var kp), kp);

    /// <summary>Creates a fresh shared secret for the holder of <paramref name="publicKey"/>.</summary>
    /// <param name="publicKey">The recipient's ML-KEM public key.</param>
    /// <param name="level">The parameter set of the key.</param>
    /// <returns>The ciphertext to send and the 32-byte shared secret to keep.</returns>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Argument"/> for a key of another size.</exception>
    public static unsafe Encapsulation MlKemEncapsulate(ReadOnlySpan<byte> publicKey, MlKemLevel level = MlKemLevel.Level768)
    {
        fixed (byte* pk = publicKey)
            return Interop.TakeEncapsulation(NativeMethods.cipherbird_ml_kem_encapsulate(
                pk, (nuint)publicKey.Length, (int)level, out var r), r);
    }

    /// <summary>
    /// Recovers the shared secret from an ML-KEM ciphertext. A modified
    /// ciphertext yields a different secret rather than an error (implicit
    /// rejection), so authenticate whatever the secret protects.
    /// </summary>
    /// <param name="ciphertext">The ciphertext from <see cref="MlKemEncapsulate"/>.</param>
    /// <param name="secretKey">The recipient's secret key.</param>
    /// <param name="level">The parameter set of the key.</param>
    /// <returns>The 32-byte shared secret.</returns>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Argument"/> for a key or ciphertext of another size.</exception>
    public static unsafe byte[] MlKemDecapsulate(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> secretKey,
                                                 MlKemLevel level = MlKemLevel.Level768)
    {
        fixed (byte* c = ciphertext)
        fixed (byte* sk = secretKey)
            return Interop.Take(NativeMethods.cipherbird_ml_kem_decapsulate(
                c, (nuint)ciphertext.Length, sk, (nuint)secretKey.Length, (int)level, out var o), o);
    }

    /// <summary>
    /// A fresh hybrid X25519 + ML-KEM-768 key pair: the shared secret stays
    /// safe while either algorithm is unbroken. Not wire-compatible with
    /// X-Wing or TLS hybrids.
    /// </summary>
    /// <returns>Each key is the X25519 part (32 bytes) followed by the ML-KEM-768 part.</returns>
    public static KeyPair HybridKemKeygen() => Interop.TakePair(NativeMethods.cipherbird_hybrid_kem_keygen(out var kp), kp);

    /// <summary>Creates a fresh hybrid shared secret for the holder of <paramref name="publicKey"/>.</summary>
    /// <param name="publicKey">The recipient's hybrid public key.</param>
    /// <returns>The ciphertext to send and the 32-byte shared secret to keep.</returns>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Argument"/> for a key of the wrong size.</exception>
    public static unsafe Encapsulation HybridKemEncapsulate(ReadOnlySpan<byte> publicKey)
    {
        fixed (byte* pk = publicKey)
            return Interop.TakeEncapsulation(NativeMethods.cipherbird_hybrid_kem_encapsulate(pk, (nuint)publicKey.Length, out var r), r);
    }

    /// <summary>Recovers the hybrid shared secret from a ciphertext.</summary>
    /// <param name="ciphertext">The ciphertext from <see cref="HybridKemEncapsulate"/>.</param>
    /// <param name="secretKey">The recipient's hybrid secret key.</param>
    /// <returns>The 32-byte shared secret.</returns>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Argument"/> for a key or ciphertext of the wrong size.</exception>
    public static unsafe byte[] HybridKemDecapsulate(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> secretKey)
    {
        fixed (byte* c = ciphertext)
        fixed (byte* sk = secretKey)
            return Interop.Take(NativeMethods.cipherbird_hybrid_kem_decapsulate(
                c, (nuint)ciphertext.Length, sk, (nuint)secretKey.Length, out var o), o);
    }
}
