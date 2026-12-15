using System.Security.Cryptography;
using System.Text;
using CipherBirdNet.Native;

namespace CipherBirdNet;

public static partial class CipherBird
{
    /// <summary>The default Argon2id pass count (opslimit): 2, libsodium's interactive setting.</summary>
    public const ulong Argon2idDefaultOps = 2;

    /// <summary>The default Argon2id memory cost: 64 MiB, libsodium's interactive setting.</summary>
    public const ulong Argon2idDefaultMemory = 64UL * 1024 * 1024;

    /// <summary>HKDF-SHA-256 (RFC 5869) extract and expand in one call.</summary>
    /// <param name="keyMaterial">The input key material, such as a shared secret.</param>
    /// <param name="salt">An optional salt; empty selects the RFC's all-zero salt.</param>
    /// <param name="info">Context that separates keys derived for different purposes.</param>
    /// <param name="outputLength">Key length in bytes, at most 8160; 32 by default.</param>
    /// <returns>The derived key.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="outputLength"/> is negative.</exception>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Limit"/> for an output length over 8160 bytes.</exception>
    public static unsafe byte[] HkdfDerive(ReadOnlySpan<byte> keyMaterial, ReadOnlySpan<byte> salt = default,
                                           ReadOnlySpan<byte> info = default, int outputLength = 32)
    {
        nuint n = Interop.Length(outputLength, nameof(outputLength));
        fixed (byte* ikm = keyMaterial)
        fixed (byte* s = salt)
        fixed (byte* i = info)
            return Interop.Take(NativeMethods.cipherbird_hkdf_derive(
                ikm, (nuint)keyMaterial.Length, s, (nuint)salt.Length, i, (nuint)info.Length, n, out var o), o);
    }

    /// <summary>HKDF-SHA-256 extract: a 32-byte pseudorandom key from <paramref name="keyMaterial"/>.</summary>
    /// <param name="keyMaterial">The input key material.</param>
    /// <param name="salt">An optional salt; empty selects the RFC's all-zero salt.</param>
    /// <returns>The 32-byte pseudorandom key (PRK) for <see cref="HkdfExpand"/>.</returns>
    public static unsafe byte[] HkdfExtract(ReadOnlySpan<byte> keyMaterial, ReadOnlySpan<byte> salt = default)
    {
        fixed (byte* ikm = keyMaterial)
        fixed (byte* s = salt)
            return Interop.Take(NativeMethods.cipherbird_hkdf_extract(s, (nuint)salt.Length, ikm, (nuint)keyMaterial.Length, out var o), o);
    }

    /// <summary>HKDF-SHA-256 expand: output key material from a pseudorandom key.</summary>
    /// <param name="prk">A pseudorandom key, usually from <see cref="HkdfExtract"/>.</param>
    /// <param name="info">Context that separates keys derived for different purposes.</param>
    /// <param name="outputLength">Key length in bytes, at most 8160; 32 by default.</param>
    /// <returns>The derived key.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="outputLength"/> is negative.</exception>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Limit"/> for an output length over 8160 bytes.</exception>
    public static unsafe byte[] HkdfExpand(ReadOnlySpan<byte> prk, ReadOnlySpan<byte> info = default, int outputLength = 32)
    {
        nuint n = Interop.Length(outputLength, nameof(outputLength));
        fixed (byte* p = prk)
        fixed (byte* i = info)
            return Interop.Take(NativeMethods.cipherbird_hkdf_expand(p, (nuint)prk.Length, i, (nuint)info.Length, n, out var o), o);
    }

    /// <summary>
    /// Stretches a passphrase into a key with Argon2id. The same passphrase,
    /// salt and costs always give the same key. The UTF-8 copy passed to the
    /// engine is cleared afterwards; the .NET string itself cannot be, so
    /// prefer the byte overload when you hold the passphrase as bytes.
    /// </summary>
    /// <param name="password">The passphrase; must not contain a NUL character.</param>
    /// <param name="salt">16 random bytes, stored next to whatever the key protects.</param>
    /// <param name="keyLength">Key length in bytes; 32 by default.</param>
    /// <param name="ops">Passes over memory (CPU cost); at least 1. See <see cref="Argon2idDefaultOps"/>.</param>
    /// <param name="memoryBytes">Memory cost in bytes, a multiple of 1024; the main cost to an attacker. See <see cref="Argon2idDefaultMemory"/>.</param>
    /// <returns>The derived key.</returns>
    /// <exception cref="ArgumentException"><paramref name="password"/> contains a NUL character.</exception>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Argument"/> for a salt that is not 16 bytes; an error status for costs the engine refuses.</exception>
    public static byte[] Argon2idDerive(string password, ReadOnlySpan<byte> salt, int keyLength = 32,
                                        ulong ops = Argon2idDefaultOps, ulong memoryBytes = Argon2idDefaultMemory)
    {
        ArgumentNullException.ThrowIfNull(password);
        var utf8 = Encoding.UTF8.GetBytes(password);
        try { return Argon2idDerive(utf8, salt, keyLength, ops, memoryBytes); }
        finally { CryptographicOperations.ZeroMemory(utf8); }
    }

    /// <summary>
    /// <see cref="Argon2idDerive(string, ReadOnlySpan{byte}, int, ulong, ulong)"/>
    /// for a passphrase held as UTF-8 bytes the caller can clear.
    /// </summary>
    /// <param name="password">The passphrase bytes; must not contain a zero byte.</param>
    /// <param name="salt">16 random bytes.</param>
    /// <param name="keyLength">Key length in bytes; 32 by default.</param>
    /// <param name="ops">Passes over memory (CPU cost); at least 1.</param>
    /// <param name="memoryBytes">Memory cost in bytes, a multiple of 1024.</param>
    /// <returns>The derived key.</returns>
    /// <exception cref="ArgumentException"><paramref name="password"/> contains a zero byte.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="keyLength"/> is negative.</exception>
    /// <exception cref="CipherBirdException"><see cref="CipherBirdStatus.Argument"/> for a salt that is not 16 bytes; an error status for costs the engine refuses.</exception>
    public static unsafe byte[] Argon2idDerive(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, int keyLength = 32,
                                               ulong ops = Argon2idDefaultOps, ulong memoryBytes = Argon2idDefaultMemory)
    {
        nuint n = Interop.Length(keyLength, nameof(keyLength));
        var z = Interop.NulTerminated(password, nameof(password));
        try
        {
            fixed (byte* pw = z)
            fixed (byte* s = salt)
                return Interop.Take(NativeMethods.cipherbird_argon2id_derive(
                    pw, s, (nuint)salt.Length, n, ops, (nuint)memoryBytes, out var o), o);
        }
        finally { CryptographicOperations.ZeroMemory(z); }
    }

    /// <summary>
    /// Hashes a password for storage, with a fresh random salt, as a PHC
    /// string ("$argon2id$v=19$m=...,t=...,p=1$salt$hash") that records the
    /// costs. Check it later with <see cref="Argon2idVerifyStr"/>.
    /// </summary>
    /// <param name="password">The password; must not contain a NUL character.</param>
    /// <param name="ops">Passes over memory (CPU cost); at least 1.</param>
    /// <param name="memoryBytes">Memory cost in bytes, a multiple of 1024.</param>
    /// <returns>The PHC string, plain ASCII.</returns>
    /// <exception cref="ArgumentException"><paramref name="password"/> contains a NUL character.</exception>
    /// <exception cref="CipherBirdException">An error status for costs the engine refuses.</exception>
    public static unsafe string Argon2idHashStr(string password, ulong ops = Argon2idDefaultOps,
                                                ulong memoryBytes = Argon2idDefaultMemory)
    {
        ArgumentNullException.ThrowIfNull(password);
        var z = Interop.NulTerminated(password, nameof(password));
        try
        {
            fixed (byte* pw = z)
            {
                var phc = Interop.Take(NativeMethods.cipherbird_argon2id_hash_str(pw, ops, (nuint)memoryBytes, out var o), o);
                return Encoding.ASCII.GetString(phc).TrimEnd('\0');
            }
        }
        finally { CryptographicOperations.ZeroMemory(z); }
    }

    /// <summary>Checks a password against a PHC string from <see cref="Argon2idHashStr"/>, at the costs it records.</summary>
    /// <param name="password">The password to check.</param>
    /// <param name="phc">The stored PHC string.</param>
    /// <returns>True when the password matches; false when it does not or the string is malformed.</returns>
    public static unsafe bool Argon2idVerifyStr(string password, string phc)
    {
        ArgumentNullException.ThrowIfNull(password);
        ArgumentNullException.ThrowIfNull(phc);
        if (phc.Contains('\0')) return false;
        var z = Interop.NulTerminated(password, nameof(password));
        var h = Interop.NulTerminated(phc, nameof(phc));
        try
        {
            fixed (byte* pw = z)
            fixed (byte* ph = h)
                return Interop.Holds(NativeMethods.cipherbird_argon2id_verify_str(pw, ph));
        }
        finally { CryptographicOperations.ZeroMemory(z); }
    }
}
