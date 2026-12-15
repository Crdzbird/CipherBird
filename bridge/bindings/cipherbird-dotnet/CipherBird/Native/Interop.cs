using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace CipherBirdNet.Native;

/// <summary>
/// Turns engine statuses into exceptions and engine buffers into managed
/// arrays. Every helper reads cipherbird_last_error() right after the call,
/// on the same thread, because the next engine call replaces it.
/// </summary>
internal static class Interop
{
    internal static CipherBirdException Failure(int status)
    {
        string message = Marshal.PtrToStringUTF8(NativeMethods.cipherbird_last_error()) ?? "";
        return new CipherBirdException((CipherBirdStatus)status, message);
    }

    internal static void Check(int status)
    {
        if (status != (int)CipherBirdStatus.Ok) throw Failure(status);
    }

    /// <summary>
    /// A check's verdict: true when it holds; false when it does not or an
    /// argument is malformed; any other status throws.
    /// </summary>
    internal static bool Holds(int status) => (CipherBirdStatus)status switch
    {
        CipherBirdStatus.Ok => true,
        CipherBirdStatus.Verify or CipherBirdStatus.Argument or CipherBirdStatus.Format => false,
        _ => throw Failure(status),
    };

    internal static byte[] Take(int status, CryptoBuffer buffer)
    {
        Check(status);
        try { return Copy(buffer); }
        finally { NativeMethods.cipherbird_buffer_free(ref buffer); }
    }

    internal static KeyPair TakePair(int status, CryptoKeyPair pair)
    {
        Check(status);
        try { return new KeyPair(Copy(pair.PublicKey), Copy(pair.SecretKey)); }
        finally { NativeMethods.cipherbird_keypair_free(ref pair); }
    }

    internal static Encapsulation TakeEncapsulation(int status, CryptoKemEncapsResult result)
    {
        Check(status);
        try { return new Encapsulation(Copy(result.Ciphertext), Copy(result.SharedSecret)); }
        finally { NativeMethods.cipherbird_kem_encaps_free(ref result); }
    }

    internal static nuint Length(int value, string name)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(value, name);
        return (nuint)value;
    }

    /// <summary>
    /// The bytes of <paramref name="utf8"/> followed by a NUL, for a
    /// const char* argument. Refuses text that itself contains a NUL, which
    /// the engine would silently cut short. The caller wipes the result.
    /// </summary>
    internal static byte[] NulTerminated(ReadOnlySpan<byte> utf8, string name)
    {
        if (utf8.IndexOf((byte)0) >= 0)
            throw new ArgumentException("cipherbird: the value must not contain a NUL character", name);
        var z = new byte[utf8.Length + 1];
        utf8.CopyTo(z);
        return z;
    }

    internal static byte[] NulTerminated(string text, string name)
    {
        var utf8 = Encoding.UTF8.GetBytes(text);
        try { return NulTerminated(utf8, name); }
        finally { CryptographicOperations.ZeroMemory(utf8); }
    }

    private static byte[] Copy(CryptoBuffer buffer)
    {
        if (buffer.Data == IntPtr.Zero || buffer.Length == 0) return Array.Empty<byte>();
        var bytes = new byte[checked((int)buffer.Length)];
        Marshal.Copy(buffer.Data, bytes, 0, bytes.Length);
        return bytes;
    }
}
