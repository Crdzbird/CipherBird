using CipherBirdNet.Native;

namespace CipherBirdNet;

public static partial class CipherBird
{
    /// <summary>A fresh Ed25519 key pair.</summary>
    /// <returns>Public key 32 bytes, secret key 64 bytes (seed || public key).</returns>
    public static KeyPair Ed25519Keygen() => Interop.TakePair(NativeMethods.cipherbird_ed25519_keygen(out var kp), kp);

    /// <summary>The Ed25519 key pair of a 32-byte seed; the same seed always gives the same pair.</summary>
    /// <param name="seed">Exactly 32 bytes of secret, uniformly random material.</param>
    /// <returns>Public key 32 bytes, secret key 64 bytes.</returns>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Argument"/> for a seed that is not 32 bytes.</exception>
    public static unsafe KeyPair Ed25519KeygenFromSeed(ReadOnlySpan<byte> seed)
    {
        fixed (byte* s = seed)
            return Interop.TakePair(NativeMethods.cipherbird_ed25519_keygen_from_seed(s, (nuint)seed.Length, out var kp), kp);
    }

    /// <summary>Signs <paramref name="message"/> with Ed25519.</summary>
    /// <param name="message">The bytes to sign.</param>
    /// <param name="secretKey">The 64-byte secret key (not the 32-byte seed).</param>
    /// <returns>The 64-byte signature.</returns>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Argument"/> for a secret key that is not 64 bytes.</exception>
    public static unsafe byte[] Ed25519Sign(ReadOnlySpan<byte> message, ReadOnlySpan<byte> secretKey)
    {
        fixed (byte* m = message)
        fixed (byte* sk = secretKey)
            return Interop.Take(NativeMethods.cipherbird_ed25519_sign(m, (nuint)message.Length, sk, (nuint)secretKey.Length, out var o), o);
    }

    /// <summary>Verifies an Ed25519 signature.</summary>
    /// <param name="message">The signed bytes.</param>
    /// <param name="signature">The 64-byte signature.</param>
    /// <param name="publicKey">The signer's 32-byte public key.</param>
    /// <returns>True when the signature holds; false otherwise or for a key or signature of the wrong size.</returns>
    public static unsafe bool Ed25519Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKey)
    {
        fixed (byte* m = message)
        fixed (byte* sig = signature)
        fixed (byte* pk = publicKey)
            return Interop.Holds(NativeMethods.cipherbird_ed25519_verify(
                m, (nuint)message.Length, sig, (nuint)signature.Length, pk, (nuint)publicKey.Length));
    }

    /// <summary>A fresh ML-DSA (FIPS 204) post-quantum signing key pair.</summary>
    /// <param name="level">The parameter set; ML-DSA-65 by default.</param>
    /// <returns>The key pair.</returns>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Unavailable"/> when the engine lacks the post-quantum family.</exception>
    public static KeyPair MlDsaKeygen(MlDsaLevel level = MlDsaLevel.Level65)
        => Interop.TakePair(NativeMethods.cipherbird_ml_dsa_keygen((int)level, out var kp), kp);

    /// <summary>Signs <paramref name="message"/> with ML-DSA.</summary>
    /// <param name="message">The bytes to sign.</param>
    /// <param name="secretKey">The secret key from <see cref="MlDsaKeygen"/> at the same level.</param>
    /// <param name="level">The parameter set the key belongs to.</param>
    /// <returns>The signature.</returns>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Argument"/> for a key of another size.</exception>
    public static unsafe byte[] MlDsaSign(ReadOnlySpan<byte> message, ReadOnlySpan<byte> secretKey, MlDsaLevel level = MlDsaLevel.Level65)
    {
        fixed (byte* m = message)
        fixed (byte* sk = secretKey)
            return Interop.Take(NativeMethods.cipherbird_ml_dsa_sign(
                m, (nuint)message.Length, sk, (nuint)secretKey.Length, (int)level, out var o), o);
    }

    /// <summary>Verifies an ML-DSA signature.</summary>
    /// <param name="message">The signed bytes.</param>
    /// <param name="signature">The signature.</param>
    /// <param name="publicKey">The signer's public key.</param>
    /// <param name="level">The parameter set of the key.</param>
    /// <returns>True when the signature holds; false otherwise or for malformed input.</returns>
    public static unsafe bool MlDsaVerify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKey,
                                          MlDsaLevel level = MlDsaLevel.Level65)
    {
        fixed (byte* m = message)
        fixed (byte* sig = signature)
        fixed (byte* pk = publicKey)
            return Interop.Holds(NativeMethods.cipherbird_ml_dsa_verify(
                m, (nuint)message.Length, sig, (nuint)signature.Length, pk, (nuint)publicKey.Length, (int)level));
    }

    /// <summary>
    /// A fresh hybrid Ed25519 + ML-DSA-65 key pair. A forgery needs breaking
    /// both the classical and the post-quantum scheme.
    /// </summary>
    /// <returns>Each key is the Ed25519 part followed by the ML-DSA-65 part.</returns>
    public static KeyPair HybridSigKeygen() => Interop.TakePair(NativeMethods.cipherbird_hybrid_sig_keygen(out var kp), kp);

    /// <summary>Signs <paramref name="message"/> with both Ed25519 and ML-DSA-65.</summary>
    /// <param name="message">The bytes to sign.</param>
    /// <param name="secretKey">The secret key from <see cref="HybridSigKeygen"/>.</param>
    /// <returns>The Ed25519 signature followed by the ML-DSA-65 signature.</returns>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Argument"/> for a key of the wrong size.</exception>
    public static unsafe byte[] HybridSigSign(ReadOnlySpan<byte> message, ReadOnlySpan<byte> secretKey)
    {
        fixed (byte* m = message)
        fixed (byte* sk = secretKey)
            return Interop.Take(NativeMethods.cipherbird_hybrid_sig_sign(m, (nuint)message.Length, sk, (nuint)secretKey.Length, out var o), o);
    }

    /// <summary>Verifies a hybrid signature; both halves must hold.</summary>
    /// <param name="message">The signed bytes.</param>
    /// <param name="signature">The hybrid signature.</param>
    /// <param name="publicKey">The signer's hybrid public key.</param>
    /// <returns>True when both signatures hold; false otherwise or for malformed input.</returns>
    public static unsafe bool HybridSigVerify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKey)
    {
        fixed (byte* m = message)
        fixed (byte* sig = signature)
        fixed (byte* pk = publicKey)
            return Interop.Holds(NativeMethods.cipherbird_hybrid_sig_verify(
                m, (nuint)message.Length, sig, (nuint)signature.Length, pk, (nuint)publicKey.Length));
    }
}
