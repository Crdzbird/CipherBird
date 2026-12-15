using CipherBirdNet.Native;

namespace CipherBirdNet;

public static partial class CipherBird
{
    /// <summary>SHA-256 of <paramref name="message"/>.</summary>
    /// <param name="message">The bytes to hash.</param>
    /// <returns>The 32-byte digest.</returns>
    public static unsafe byte[] Sha256(ReadOnlySpan<byte> message)
    {
        fixed (byte* m = message)
            return Interop.Take(NativeMethods.cipherbird_sha256(m, (nuint)message.Length, out var o), o);
    }

    /// <summary>SHA-512 of <paramref name="message"/>.</summary>
    /// <param name="message">The bytes to hash.</param>
    /// <returns>The 64-byte digest.</returns>
    public static unsafe byte[] Sha512(ReadOnlySpan<byte> message)
    {
        fixed (byte* m = message)
            return Interop.Take(NativeMethods.cipherbird_sha512(m, (nuint)message.Length, out var o), o);
    }

    /// <summary>BLAKE2b-512 of <paramref name="message"/>, keyed when <paramref name="key"/> is not empty.</summary>
    /// <param name="message">The bytes to hash.</param>
    /// <param name="key">Empty for a plain hash, or a MAC key of 16 to 64 bytes.</param>
    /// <returns>The 64-byte digest.</returns>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Argument"/> for a key of the wrong size.</exception>
    public static unsafe byte[] Blake2b(ReadOnlySpan<byte> message, ReadOnlySpan<byte> key = default)
    {
        fixed (byte* m = message)
        fixed (byte* k = key)
            return Interop.Take(NativeMethods.cipherbird_blake2b(m, (nuint)message.Length, k, (nuint)key.Length, out var o), o);
    }

    /// <summary>BLAKE3 of <paramref name="message"/>, at any output length (BLAKE3 is an XOF).</summary>
    /// <param name="message">The bytes to hash.</param>
    /// <param name="outputLength">Digest length in bytes; 32 by default.</param>
    /// <returns>The digest.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="outputLength"/> is negative.</exception>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Unavailable"/> when the engine lacks BLAKE3.</exception>
    public static unsafe byte[] Blake3(ReadOnlySpan<byte> message, int outputLength = 32)
    {
        nuint n = Interop.Length(outputLength, nameof(outputLength));
        fixed (byte* m = message)
            return Interop.Take(NativeMethods.cipherbird_blake3(m, (nuint)message.Length, n, out var o), o);
    }

    /// <summary>Keyed BLAKE3, a MAC.</summary>
    /// <param name="message">The bytes to authenticate.</param>
    /// <param name="key">Exactly 32 bytes.</param>
    /// <param name="outputLength">Tag length in bytes; 32 by default.</param>
    /// <returns>The tag.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="outputLength"/> is negative.</exception>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Argument"/> for a key that is not 32 bytes.</exception>
    public static unsafe byte[] Blake3Keyed(ReadOnlySpan<byte> message, ReadOnlySpan<byte> key, int outputLength = 32)
    {
        nuint n = Interop.Length(outputLength, nameof(outputLength));
        fixed (byte* m = message)
        fixed (byte* k = key)
            return Interop.Take(NativeMethods.cipherbird_blake3_keyed(m, (nuint)message.Length, k, (nuint)key.Length, n, out var o), o);
    }

    /// <summary>BLAKE3 key derivation: a subkey of <paramref name="keyMaterial"/> for one purpose.</summary>
    /// <param name="context">A fixed, application-unique string naming the purpose, such as "myapp 2026 session key".</param>
    /// <param name="keyMaterial">The input key material.</param>
    /// <param name="outputLength">Key length in bytes; 32 by default.</param>
    /// <returns>The derived key.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="context"/> is null.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="outputLength"/> is negative.</exception>
    public static unsafe byte[] Blake3DeriveKey(string context, ReadOnlySpan<byte> keyMaterial, int outputLength = 32)
    {
        ArgumentNullException.ThrowIfNull(context);
        nuint n = Interop.Length(outputLength, nameof(outputLength));
        fixed (byte* ikm = keyMaterial)
            return Interop.Take(NativeMethods.cipherbird_blake3_derive_key(context, ikm, (nuint)keyMaterial.Length, n, out var o), o);
    }

    /// <summary>HMAC-SHA-256 of <paramref name="message"/>.</summary>
    /// <param name="message">The bytes to authenticate.</param>
    /// <param name="key">The MAC key, at least 32 bytes.</param>
    /// <returns>The 32-byte tag.</returns>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Format"/> for a key shorter than 32 bytes.</exception>
    public static unsafe byte[] HmacSha256(ReadOnlySpan<byte> message, ReadOnlySpan<byte> key)
    {
        fixed (byte* m = message)
        fixed (byte* k = key)
            return Interop.Take(NativeMethods.cipherbird_hmac_sha256(m, (nuint)message.Length, k, (nuint)key.Length, out var o), o);
    }

    /// <summary>Checks an HMAC-SHA-256 tag in constant time.</summary>
    /// <param name="message">The authenticated bytes.</param>
    /// <param name="mac">The tag to check.</param>
    /// <param name="key">The MAC key.</param>
    /// <returns>True when the tag is right; false otherwise or for a malformed argument.</returns>
    public static unsafe bool HmacSha256Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> mac, ReadOnlySpan<byte> key)
    {
        fixed (byte* m = message)
        fixed (byte* t = mac)
        fixed (byte* k = key)
            return Interop.Holds(NativeMethods.cipherbird_hmac_sha256_verify(
                m, (nuint)message.Length, t, (nuint)mac.Length, k, (nuint)key.Length));
    }

    /// <summary>HMAC-SHA-512 of <paramref name="message"/>.</summary>
    /// <param name="message">The bytes to authenticate.</param>
    /// <param name="key">The MAC key.</param>
    /// <returns>The 64-byte tag.</returns>
    public static unsafe byte[] HmacSha512(ReadOnlySpan<byte> message, ReadOnlySpan<byte> key)
    {
        fixed (byte* m = message)
        fixed (byte* k = key)
            return Interop.Take(NativeMethods.cipherbird_hmac_sha512(m, (nuint)message.Length, k, (nuint)key.Length, out var o), o);
    }

    /// <summary>Checks an HMAC-SHA-512 tag in constant time.</summary>
    /// <param name="message">The authenticated bytes.</param>
    /// <param name="mac">The tag to check.</param>
    /// <param name="key">The MAC key.</param>
    /// <returns>True when the tag is right; false otherwise or for a malformed argument.</returns>
    public static unsafe bool HmacSha512Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> mac, ReadOnlySpan<byte> key)
    {
        fixed (byte* m = message)
        fixed (byte* t = mac)
        fixed (byte* k = key)
            return Interop.Holds(NativeMethods.cipherbird_hmac_sha512_verify(
                m, (nuint)message.Length, t, (nuint)mac.Length, k, (nuint)key.Length));
    }
}
