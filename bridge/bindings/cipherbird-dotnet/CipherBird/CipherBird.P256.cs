using System.Security.Cryptography;
using System.Text;
using CipherBirdNet.Native;

namespace CipherBirdNet;

public static partial class CipherBird
{
    private const int P256SecretKeyBytes = 32;

    /// <summary>Whether the engine carries P-256 (the desktop engines do; trimmed mobile and web engines do not).</summary>
    /// <returns>True when the P256 methods work.</returns>
    public static bool P256Available() => NativeMethods.cipherbird_p256_available() != 0;

    /// <summary>Whether <see cref="P256Sign"/> derives its nonce from the key and message (RFC 6979) rather than drawing it at random.</summary>
    /// <returns>True for deterministic nonces.</returns>
    public static bool P256DeterministicNonces() => NativeMethods.cipherbird_p256_available() == 2;

    /// <summary>A fresh P-256 (secp256r1) key pair for ECDSA, as used by JWS ES256.</summary>
    /// <returns>Secret key 32 bytes (the scalar, big-endian); public key 65 bytes (0x04 || X || Y).</returns>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Unavailable"/> when <see cref="P256Available"/> is false.</exception>
    public static KeyPair P256GenerateKey() => Interop.TakePair(NativeMethods.cipherbird_p256_keygen(out var kp), kp);

    /// <summary>The public key of a P-256 secret key.</summary>
    /// <param name="secretKey">The 32-byte secret key.</param>
    /// <returns>The 65-byte uncompressed public key.</returns>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Argument"/> for a key that is not 32 bytes or out of range.</exception>
    public static unsafe byte[] P256PublicKey(ReadOnlySpan<byte> secretKey)
    {
        fixed (byte* sk = secretKey)
            return Interop.Take(NativeMethods.cipherbird_p256_public_key(sk, (nuint)secretKey.Length, out var o), o);
    }

    /// <summary>ECDSA P-256 over SHA-256(<paramref name="message"/>): the ES256 signature of JWS.</summary>
    /// <param name="secretKey">The 32-byte secret key.</param>
    /// <param name="message">The bytes to sign; they are hashed with SHA-256 first.</param>
    /// <returns>The 64-byte signature r || s (IEEE P1363), the form JWS and .NET's ECDsa use.</returns>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Argument"/> for a key that is not 32 bytes or out of range.</exception>
    public static unsafe byte[] P256Sign(ReadOnlySpan<byte> secretKey, ReadOnlySpan<byte> message)
    {
        fixed (byte* sk = secretKey)
        fixed (byte* m = message)
            return Interop.Take(NativeMethods.cipherbird_p256_sign(sk, (nuint)secretKey.Length, m, (nuint)message.Length, out var o), o);
    }

    /// <summary>Verifies an ES256 signature. Both low-s and high-s signatures are accepted, as FIPS 186-5 and JWS allow.</summary>
    /// <param name="publicKey">The 65-byte uncompressed public key.</param>
    /// <param name="message">The signed bytes.</param>
    /// <param name="signature">The 64-byte r || s signature.</param>
    /// <returns>True when the signature holds; false otherwise, for an off-curve key or a malformed signature.</returns>
    public static unsafe bool P256Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
    {
        fixed (byte* pk = publicKey)
        fixed (byte* m = message)
        fixed (byte* sig = signature)
            return Interop.Holds(NativeMethods.cipherbird_p256_verify(
                pk, (nuint)publicKey.Length, m, (nuint)message.Length, sig, (nuint)signature.Length));
    }

    /// <summary>
    /// Imports an unencrypted PKCS#8 P-256 private key in DER form, with a
    /// strict parse (no trailing bytes, no other curve, no encryption).
    /// </summary>
    /// <param name="der">The PKCS#8 PrivateKeyInfo bytes.</param>
    /// <returns>The key pair; the public key is derived from the scalar.</returns>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Format"/> for malformed input or a key on another curve.</exception>
    public static unsafe KeyPair P256PrivateKeyFromPkcs8(ReadOnlySpan<byte> der)
    {
        fixed (byte* d = der)
            return SplitP256(Interop.Take(NativeMethods.cipherbird_p256_import_pkcs8_der(d, (nuint)der.Length, out var o), o));
    }

    /// <summary>
    /// Imports one PEM block labelled PRIVATE KEY, such as the .p8 file Apple
    /// issues for push notifications. Encrypted and "EC PRIVATE KEY" blocks are refused.
    /// </summary>
    /// <param name="pem">The PEM text.</param>
    /// <returns>The key pair.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="pem"/> is null.</exception>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Format"/> for a malformed key; <see cref="CipherBirdStatus.Failed"/> for a block with another label.</exception>
    public static unsafe KeyPair P256PrivateKeyFromPem(string pem)
    {
        ArgumentNullException.ThrowIfNull(pem);
        var bytes = Encoding.UTF8.GetBytes(pem);
        try
        {
            fixed (byte* p = bytes)
                return SplitP256(Interop.Take(NativeMethods.cipherbird_p256_import_pkcs8_pem(p, (nuint)bytes.Length, out var o), o));
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private static KeyPair SplitP256(byte[] secretThenPublic)
    {
        try
        {
            return new KeyPair(secretThenPublic[P256SecretKeyBytes..], secretThenPublic[..P256SecretKeyBytes]);
        }
        finally { CryptographicOperations.ZeroMemory(secretThenPublic); }
    }
}
