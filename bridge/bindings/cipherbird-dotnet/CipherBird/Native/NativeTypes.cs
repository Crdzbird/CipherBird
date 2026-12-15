using System.Runtime.InteropServices;

namespace CipherBirdNet.Native;

/// <summary>The C ABI's CryptoBuffer: bytes the engine allocated.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct CryptoBuffer
{
    public IntPtr Data;
    public nuint Length;
}

/// <summary>The C ABI's CryptoKeyPair.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct CryptoKeyPair
{
    public CryptoBuffer PublicKey;
    public CryptoBuffer SecretKey;
}

/// <summary>The C ABI's CryptoKemEncapsResult.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct CryptoKemEncapsResult
{
    public CryptoBuffer Ciphertext;
    public CryptoBuffer SharedSecret;
}
