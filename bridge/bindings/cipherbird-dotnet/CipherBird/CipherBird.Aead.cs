using CipherBirdNet.Native;

namespace CipherBirdNet;

public static partial class CipherBird
{
    /// <summary>
    /// Encrypts and authenticates with XChaCha20-Poly1305 under a fresh
    /// random 24-byte nonce, so one key can seal any number of messages.
    /// </summary>
    /// <param name="plaintext">The bytes to protect.</param>
    /// <param name="key">A 32-byte key, such as <c>RandomBytes(32)</c>.</param>
    /// <param name="aad">Optional associated data: authenticated, not encrypted; the same bytes must be given to decrypt.</param>
    /// <returns>nonce (24) || ciphertext || tag (16): 40 bytes longer than the plaintext.</returns>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Argument"/> for a key that is not 32 bytes.</exception>
    public static unsafe byte[] XChaCha20Encrypt(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> key, ReadOnlySpan<byte> aad = default)
    {
        fixed (byte* p = plaintext)
        fixed (byte* k = key)
        fixed (byte* a = aad)
            return Interop.Take(NativeMethods.cipherbird_xchacha20_encrypt(
                p, (nuint)plaintext.Length, k, (nuint)key.Length, a, (nuint)aad.Length, out var o), o);
    }

    /// <summary>Decrypts the output of <see cref="XChaCha20Encrypt"/>. Fails closed: nothing is returned unless the tag holds.</summary>
    /// <param name="ciphertext">nonce || ciphertext || tag.</param>
    /// <param name="key">The 32-byte key it was sealed under.</param>
    /// <param name="aad">The associated data it was sealed with.</param>
    /// <returns>The plaintext.</returns>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Verify"/> for a wrong key, wrong AAD or any modified byte.</exception>
    public static unsafe byte[] XChaCha20Decrypt(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> key, ReadOnlySpan<byte> aad = default)
    {
        fixed (byte* c = ciphertext)
        fixed (byte* k = key)
        fixed (byte* a = aad)
            return Interop.Take(NativeMethods.cipherbird_xchacha20_decrypt(
                c, (nuint)ciphertext.Length, k, (nuint)key.Length, a, (nuint)aad.Length, out var o), o);
    }

    /// <summary>Whether AES-256-GCM can run here (it needs hardware AES on some engines).</summary>
    /// <returns>True when <see cref="Aes256GcmEncrypt"/> is available.</returns>
    public static bool Aes256GcmAvailable() => NativeMethods.cipherbird_aes256gcm_available() != 0;

    /// <summary>Encrypts and authenticates with AES-256-GCM under a fresh random 12-byte nonce.</summary>
    /// <param name="plaintext">The bytes to protect.</param>
    /// <param name="key">A 32-byte key.</param>
    /// <param name="aad">Optional associated data.</param>
    /// <returns>nonce (12) || ciphertext || tag (16).</returns>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Argument"/> for a key that is not 32 bytes; <see cref="CipherBirdStatus.Unavailable"/> when <see cref="Aes256GcmAvailable"/> is false.</exception>
    public static unsafe byte[] Aes256GcmEncrypt(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> key, ReadOnlySpan<byte> aad = default)
    {
        fixed (byte* p = plaintext)
        fixed (byte* k = key)
        fixed (byte* a = aad)
            return Interop.Take(NativeMethods.cipherbird_aes256gcm_encrypt(
                p, (nuint)plaintext.Length, k, (nuint)key.Length, a, (nuint)aad.Length, out var o), o);
    }

    /// <summary>Decrypts the output of <see cref="Aes256GcmEncrypt"/>. Fails closed.</summary>
    /// <param name="ciphertext">nonce || ciphertext || tag.</param>
    /// <param name="key">The 32-byte key.</param>
    /// <param name="aad">The associated data it was sealed with.</param>
    /// <returns>The plaintext.</returns>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Verify"/> for a wrong key, wrong AAD or any modified byte.</exception>
    public static unsafe byte[] Aes256GcmDecrypt(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> key, ReadOnlySpan<byte> aad = default)
    {
        fixed (byte* c = ciphertext)
        fixed (byte* k = key)
        fixed (byte* a = aad)
            return Interop.Take(NativeMethods.cipherbird_aes256gcm_decrypt(
                c, (nuint)ciphertext.Length, k, (nuint)key.Length, a, (nuint)aad.Length, out var o), o);
    }

    /// <summary>
    /// Key-committing AEAD: like <see cref="XChaCha20Encrypt"/>, but a
    /// ciphertext opens under exactly one key, which matters when several
    /// parties hold different keys for the same data.
    /// </summary>
    /// <param name="plaintext">The bytes to protect.</param>
    /// <param name="key">A 32-byte key.</param>
    /// <param name="aad">Optional associated data.</param>
    /// <returns>commitment (32) || nonce || ciphertext || tag.</returns>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Argument"/> for a key that is not 32 bytes.</exception>
    public static unsafe byte[] CommittingEncrypt(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> key, ReadOnlySpan<byte> aad = default)
    {
        fixed (byte* p = plaintext)
        fixed (byte* k = key)
        fixed (byte* a = aad)
            return Interop.Take(NativeMethods.cipherbird_committing_encrypt(
                p, (nuint)plaintext.Length, k, (nuint)key.Length, a, (nuint)aad.Length, out var o), o);
    }

    /// <summary>Decrypts the output of <see cref="CommittingEncrypt"/>. Fails closed.</summary>
    /// <param name="ciphertext">The committing envelope.</param>
    /// <param name="key">The 32-byte key.</param>
    /// <param name="aad">The associated data it was sealed with.</param>
    /// <returns>The plaintext.</returns>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Verify"/> for a wrong key, wrong AAD or any modified byte.</exception>
    public static unsafe byte[] CommittingDecrypt(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> key, ReadOnlySpan<byte> aad = default)
    {
        fixed (byte* c = ciphertext)
        fixed (byte* k = key)
        fixed (byte* a = aad)
            return Interop.Take(NativeMethods.cipherbird_committing_decrypt(
                c, (nuint)ciphertext.Length, k, (nuint)key.Length, a, (nuint)aad.Length, out var o), o);
    }

    /// <summary>
    /// MolecularVault under a 32-byte master key: a cascade of
    /// XChaCha20-Poly1305 and AES-256-GCM-SIV under a key-committing outer
    /// layer. For data that must survive a break of one cipher family.
    /// </summary>
    /// <param name="plaintext">The bytes to protect.</param>
    /// <param name="key">A 32-byte master key.</param>
    /// <param name="aad">Optional associated data.</param>
    /// <returns>The MolecularVault envelope ("MVLT").</returns>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Argument"/> for a key that is not 32 bytes; <see cref="CipherBirdStatus.Unavailable"/> without the OpenSSL family.</exception>
    public static unsafe byte[] MolecularSealWithKey(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> key, ReadOnlySpan<byte> aad = default)
    {
        fixed (byte* p = plaintext)
        fixed (byte* k = key)
        fixed (byte* a = aad)
            return Interop.Take(NativeMethods.cipherbird_molecular_seal_with_key(
                p, (nuint)plaintext.Length, k, (nuint)key.Length, a, (nuint)aad.Length, out var o), o);
    }

    /// <summary>Opens the output of <see cref="MolecularSealWithKey"/>. Fails closed.</summary>
    /// <param name="ciphertext">The MolecularVault envelope.</param>
    /// <param name="key">The 32-byte master key.</param>
    /// <param name="aad">The associated data it was sealed with.</param>
    /// <returns>The plaintext.</returns>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Verify"/> for a wrong key or modified envelope; <see cref="CipherBirdStatus.Format"/> for bytes that are not an envelope.</exception>
    public static unsafe byte[] MolecularOpenWithKey(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> key, ReadOnlySpan<byte> aad = default)
    {
        fixed (byte* c = ciphertext)
        fixed (byte* k = key)
        fixed (byte* a = aad)
            return Interop.Take(NativeMethods.cipherbird_molecular_open_with_key(
                c, (nuint)ciphertext.Length, k, (nuint)key.Length, a, (nuint)aad.Length, out var o), o);
    }
}
