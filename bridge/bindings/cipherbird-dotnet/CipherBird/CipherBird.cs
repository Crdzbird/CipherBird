using System.Runtime.InteropServices;

namespace CipherBirdNet;

[StructLayout(LayoutKind.Sequential)]
internal struct CryptoBuffer { public IntPtr data; public nuint len; }

[StructLayout(LayoutKind.Sequential)]
internal struct CryptoKeyPair { public CryptoBuffer public_key; public CryptoBuffer secret_key; }

[StructLayout(LayoutKind.Sequential)]
internal struct CryptoKemEncapsResult { public CryptoBuffer ciphertext; public CryptoBuffer shared_secret; }

/// <summary>
/// CipherBird P/Invoke binding. The package carries the engine for each
/// supported runtime under runtimes/&lt;rid&gt;/native/ (osx-arm64, linux-x64,
/// linux-arm64, win-x64); the runtime picks the right one, and
/// CIPHERBIRD_LIBRARY points at another build instead.
/// </summary>
public static class CipherBird
{
    private const string Lib = "cipherbird";

    static CipherBird()
    {
        NativeLibrary.SetDllImportResolver(typeof(CipherBird).Assembly, Resolve);
    }

    private static IntPtr Resolve(string name, System.Reflection.Assembly asm, DllImportSearchPath? search)
    {
        if (name != Lib) return IntPtr.Zero;
        string? env = Environment.GetEnvironmentVariable("CIPHERBIRD_LIBRARY");
        if (!string.IsNullOrEmpty(env)) return NativeLibrary.Load(env);
        string? bundled = BundledPath();
        if (bundled != null && File.Exists(bundled)) return NativeLibrary.Load(bundled);
        return IntPtr.Zero;
    }

    /// <summary>
    /// The engine under the application's runtimes/ folder, which is where a
    /// project reference or a RID-neutral publish copies it. A NuGet install
    /// also resolves through deps.json when this file is absent.
    /// </summary>
    private static string? BundledPath()
    {
        string? os = OperatingSystem.IsMacOS() ? "osx"
                   : OperatingSystem.IsLinux() ? "linux"
                   : OperatingSystem.IsWindows() ? "win" : null;
        string? arch = RuntimeInformation.ProcessArchitecture switch
        {
            Architecture.Arm64 => "arm64",
            Architecture.X64 => "x64",
            _ => null,
        };
        if (os == null || arch == null) return null;
        string file = os switch { "osx" => "libcipherbird.dylib", "win" => "cipherbird.dll", _ => "libcipherbird.so" };
        return Path.Combine(AppContext.BaseDirectory, "runtimes", $"{os}-{arch}", "native", file);
    }

    [DllImport(Lib)] private static extern int cipherbird_init();
    [DllImport(Lib)] private static extern IntPtr cipherbird_version();
    [DllImport(Lib)] private static extern uint cipherbird_abi_version();
    [DllImport(Lib)] private static extern uint cipherbird_features();
    [DllImport(Lib)] private static extern IntPtr cipherbird_last_error();
    [DllImport(Lib)] private static extern int cipherbird_sha256(byte[] msg, nuint len, out CryptoBuffer o);
    [DllImport(Lib)] private static extern int cipherbird_hybrid_kem_keygen(out CryptoKeyPair o);
    [DllImport(Lib)] private static extern int cipherbird_hybrid_kem_encapsulate(byte[] pk, nuint len, out CryptoKemEncapsResult o);
    [DllImport(Lib)] private static extern int cipherbird_hybrid_kem_decapsulate(byte[] ct, nuint ctLen, byte[] sk, nuint skLen, out CryptoBuffer o);
    [DllImport(Lib)] private static extern void cipherbird_buffer_free(ref CryptoBuffer buf);
    [DllImport(Lib)] private static extern void cipherbird_keypair_free(ref CryptoKeyPair kp);
    [DllImport(Lib)] private static extern void cipherbird_kem_encaps_free(ref CryptoKemEncapsResult r);
    [DllImport(Lib)] private static extern int cipherbird_random_bytes(nuint n, out CryptoBuffer o);

    /* Primitives the composable Recipe pipeline is built from. */
    [DllImport(Lib)] private static extern int cipherbird_argon2id_derive(
        byte[] passwordZ, byte[] salt, nuint saltLen, nuint keyLen, ulong ops, nuint memoryBytes, out CryptoBuffer o);
    [DllImport(Lib)] private static extern int cipherbird_hkdf_derive(
        byte[] ikm, nuint ikmLen, byte[] salt, nuint saltLen, byte[] info, nuint infoLen, nuint outLen, out CryptoBuffer o);
    [DllImport(Lib)] private static extern int cipherbird_xchacha20_encrypt(byte[] pt, nuint ptLen, byte[] k, nuint kLen, byte[] aad, nuint aadLen, out CryptoBuffer o);
    [DllImport(Lib)] private static extern int cipherbird_xchacha20_decrypt(byte[] ct, nuint ctLen, byte[] k, nuint kLen, byte[] aad, nuint aadLen, out CryptoBuffer o);
    [DllImport(Lib)] private static extern int cipherbird_aes256gcm_encrypt(byte[] pt, nuint ptLen, byte[] k, nuint kLen, byte[] aad, nuint aadLen, out CryptoBuffer o);
    [DllImport(Lib)] private static extern int cipherbird_aes256gcm_decrypt(byte[] ct, nuint ctLen, byte[] k, nuint kLen, byte[] aad, nuint aadLen, out CryptoBuffer o);
    [DllImport(Lib)] private static extern int cipherbird_committing_encrypt(byte[] pt, nuint ptLen, byte[] k, nuint kLen, byte[] aad, nuint aadLen, out CryptoBuffer o);
    [DllImport(Lib)] private static extern int cipherbird_committing_decrypt(byte[] ct, nuint ctLen, byte[] k, nuint kLen, byte[] aad, nuint aadLen, out CryptoBuffer o);
    [DllImport(Lib)] private static extern int cipherbird_molecular_seal_with_key(byte[] pt, nuint ptLen, byte[] k, nuint kLen, byte[] aad, nuint aadLen, out CryptoBuffer o);
    [DllImport(Lib)] private static extern int cipherbird_molecular_open_with_key(byte[] ct, nuint ctLen, byte[] k, nuint kLen, byte[] aad, nuint aadLen, out CryptoBuffer o);
    [DllImport(Lib)] private static extern int cipherbird_ed25519_keygen(out CryptoKeyPair o);
    [DllImport(Lib)] private static extern int cipherbird_ed25519_keygen_from_seed(byte[] seed, nuint len, out CryptoKeyPair o);
    [DllImport(Lib)] private static extern int cipherbird_ed25519_sign(byte[] msg, nuint msgLen, byte[] sk, nuint skLen, out CryptoBuffer o);
    [DllImport(Lib)] private static extern int cipherbird_ed25519_verify(byte[] msg, nuint msgLen, byte[] sig, nuint sigLen, byte[] pk, nuint pkLen);
    [DllImport(Lib)] private static extern int cipherbird_hybrid_sig_keygen(out CryptoKeyPair o);
    [DllImport(Lib)] private static extern int cipherbird_hybrid_sig_sign(byte[] msg, nuint msgLen, byte[] sk, nuint skLen, out CryptoBuffer o);
    [DllImport(Lib)] private static extern int cipherbird_hybrid_sig_verify(byte[] msg, nuint msgLen, byte[] sig, nuint sigLen, byte[] pk, nuint pkLen);
    [DllImport(Lib)] private static extern int cipherbird_entropy_from_file_deterministic(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string path, out IntPtr handle);
    [DllImport(Lib)] private static extern int cipherbird_entropy_symmetric_key(IntPtr h, out CryptoBuffer o);
    [DllImport(Lib)] private static extern void cipherbird_entropy_free(IntPtr h);
    [DllImport(Lib)] private static extern int cipherbird_stego_embed(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string cover, byte[] payload, nuint len,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string outPath);
    [DllImport(Lib)] private static extern int cipherbird_stego_extract(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string path, out CryptoBuffer o);
    [DllImport(Lib)] private static extern int cipherbird_fec_encode(byte[] data, nuint len, int scheme, out CryptoBuffer o);
    [DllImport(Lib)] private static extern int cipherbird_fec_decode(byte[] data, nuint len, int scheme, nuint originalLen, out CryptoBuffer o);

    private static byte[] Read(CryptoBuffer b)
    {
        if (b.data == IntPtr.Zero || b.len == 0) return Array.Empty<byte>();
        var outBytes = new byte[(int)b.len];
        Marshal.Copy(b.data, outBytes, 0, (int)b.len);
        return outBytes;
    }

    /// <summary>
    /// The exception for a failed call, built from the status and the
    /// engine's message for it. Call it right after the failing call: the
    /// message is thread-local and the next engine call replaces it.
    /// </summary>
    private static CipherBirdException Failure(int status)
    {
        string message = Marshal.PtrToStringUTF8(cipherbird_last_error()) ?? "";
        return new CipherBirdException((CipherBirdStatus)status, message);
    }

    /// <summary>Throws the typed error unless <paramref name="status"/> is OK.</summary>
    private static void Check(int status)
    {
        if (status != (int)CipherBirdStatus.Ok) throw Failure(status);
    }

    /// <summary>
    /// The outcome of a check: true when it holds, false when it does not or
    /// when an argument is malformed (as before ABI v4); any other status
    /// means the check could not be made and throws.
    /// </summary>
    private static bool Holds(int status) => (CipherBirdStatus)status switch
    {
        CipherBirdStatus.Ok => true,
        CipherBirdStatus.Verify or CipherBirdStatus.Argument or CipherBirdStatus.Format => false,
        _ => throw Failure(status),
    };

    /// <summary>Checks the status, then copies the buffer out and frees it.</summary>
    private static byte[] Take(int status, CryptoBuffer buf)
    {
        Check(status);
        try { return Read(buf); }
        finally { cipherbird_buffer_free(ref buf); }
    }

    private static (byte[] pub, byte[] sec) Keypair(int status, CryptoKeyPair kp)
    {
        Check(status);
        try { return (Read(kp.public_key), Read(kp.secret_key)); }
        finally { cipherbird_keypair_free(ref kp); }
    }

    /// <summary>Initializes the engine; call it once before any other function.</summary>
    public static void Init() => Check(cipherbird_init());

    /// <summary>The engine version, MAJOR.MINOR.PATCH.</summary>
    public static string Version() => Marshal.PtrToStringUTF8(cipherbird_version()) ?? "";

    /// <summary>The engine's C ABI version, (major &lt;&lt; 16) | minor.</summary>
    public static uint AbiVersion() => cipherbird_abi_version();

    /// <summary>The algorithm families the loaded engine was built with.</summary>
    public static EngineFeature Features() => (EngineFeature)cipherbird_features();

    /// <summary>True when the loaded engine was built with every family in <paramref name="feature"/>.</summary>
    public static bool Has(EngineFeature feature) => (Features() & feature) == feature;

    public static byte[] Sha256(byte[] msg) => Take(cipherbird_sha256(msg, (nuint)msg.Length, out var o), o);

    public static (byte[] pub, byte[] sec) HybridKemKeygen() => Keypair(cipherbird_hybrid_kem_keygen(out var kp), kp);
    public static (byte[] ct, byte[] ss) HybridKemEncapsulate(byte[] pk)
    {
        Check(cipherbird_hybrid_kem_encapsulate(pk, (nuint)pk.Length, out var r));
        try { return (Read(r.ciphertext), Read(r.shared_secret)); }
        finally { cipherbird_kem_encaps_free(ref r); }
    }
    public static byte[] HybridKemDecapsulate(byte[] ct, byte[] sk)
        => Take(cipherbird_hybrid_kem_decapsulate(ct, (nuint)ct.Length, sk, (nuint)sk.Length, out var o), o);

    /* Primitives used by Recipe */

    /// <summary><paramref name="n"/> cryptographically secure random bytes.</summary>
    public static byte[] RandomBytes(int n) => Take(cipherbird_random_bytes((nuint)n, out var o), o);

    /// <summary>
    /// Stretch a passphrase into a key with Argon2id. The UTF-8 copy handed to
    /// the engine is cleared afterwards; a .NET string itself cannot be, so
    /// prefer the byte[] overload when the passphrase is held as bytes.
    /// </summary>
    public static byte[] Argon2idDerive(string password, byte[] salt, int keyLen, ulong ops, ulong memoryBytes)
    {
        var pw = System.Text.Encoding.UTF8.GetBytes(password);
        try { return Argon2idDerive(pw, salt, keyLen, ops, memoryBytes); }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(pw); }
    }

    /// <summary>Argon2idDerive for a passphrase held as bytes the caller can clear.</summary>
    public static byte[] Argon2idDerive(byte[] password, byte[] salt, int keyLen, ulong ops, ulong memoryBytes)
    {
        var z = new byte[password.Length + 1];
        Buffer.BlockCopy(password, 0, z, 0, password.Length);
        try { return Take(cipherbird_argon2id_derive(z, salt, (nuint)salt.Length, (nuint)keyLen, ops, (nuint)memoryBytes, out var o), o); }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(z); }
    }

    /// <summary>One-shot HKDF: extract + expand to <paramref name="outLen"/> bytes.</summary>
    public static byte[] HkdfDerive(byte[] ikm, byte[] salt, byte[] info, int outLen)
        => Take(cipherbird_hkdf_derive(ikm, (nuint)ikm.Length, salt, (nuint)salt.Length,
                                      info, (nuint)info.Length, (nuint)outLen, out var o), o);

    /// <summary>XChaCha20-Poly1305 AEAD encryption.</summary>
    public static byte[] XChaCha20Encrypt(byte[] pt, byte[] key, byte[] aad)
        => Take(cipherbird_xchacha20_encrypt(pt, (nuint)pt.Length, key, (nuint)key.Length, aad, (nuint)aad.Length, out var o), o);
    /// <summary>XChaCha20-Poly1305 AEAD decryption. Fails closed.</summary>
    public static byte[] XChaCha20Decrypt(byte[] ct, byte[] key, byte[] aad)
        => Take(cipherbird_xchacha20_decrypt(ct, (nuint)ct.Length, key, (nuint)key.Length, aad, (nuint)aad.Length, out var o), o);
    /// <summary>AES-256-GCM AEAD encryption.</summary>
    public static byte[] Aes256GcmEncrypt(byte[] pt, byte[] key, byte[] aad)
        => Take(cipherbird_aes256gcm_encrypt(pt, (nuint)pt.Length, key, (nuint)key.Length, aad, (nuint)aad.Length, out var o), o);
    /// <summary>AES-256-GCM AEAD decryption. Fails closed.</summary>
    public static byte[] Aes256GcmDecrypt(byte[] ct, byte[] key, byte[] aad)
        => Take(cipherbird_aes256gcm_decrypt(ct, (nuint)ct.Length, key, (nuint)key.Length, aad, (nuint)aad.Length, out var o), o);
    /// <summary>Key-committing AEAD (UtC): binds the ciphertext to exactly one key.</summary>
    public static byte[] CommittingEncrypt(byte[] pt, byte[] key, byte[] aad)
        => Take(cipherbird_committing_encrypt(pt, (nuint)pt.Length, key, (nuint)key.Length, aad, (nuint)aad.Length, out var o), o);
    /// <summary>Key-committing AEAD decryption. Fails closed.</summary>
    public static byte[] CommittingDecrypt(byte[] ct, byte[] key, byte[] aad)
        => Take(cipherbird_committing_decrypt(ct, (nuint)ct.Length, key, (nuint)key.Length, aad, (nuint)aad.Length, out var o), o);
    /// <summary>MolecularVault cascade under a raw 32-byte master key.</summary>
    public static byte[] MolecularSealWithKey(byte[] pt, byte[] key, byte[] aad)
        => Take(cipherbird_molecular_seal_with_key(pt, (nuint)pt.Length, key, (nuint)key.Length, aad, (nuint)aad.Length, out var o), o);
    /// <summary>Open a MolecularVault envelope. Fails closed.</summary>
    public static byte[] MolecularOpenWithKey(byte[] ct, byte[] key, byte[] aad)
        => Take(cipherbird_molecular_open_with_key(ct, (nuint)ct.Length, key, (nuint)key.Length, aad, (nuint)aad.Length, out var o), o);

    /// <summary>Ed25519 keypair from the OS CSPRNG.</summary>
    public static (byte[] pub, byte[] sec) Ed25519Keygen() => Keypair(cipherbird_ed25519_keygen(out var kp), kp);
    /// <summary>Ed25519 keypair derived deterministically from a 32-byte seed.</summary>
    public static (byte[] pub, byte[] sec) Ed25519KeygenFromSeed(byte[] seed)
        => Keypair(cipherbird_ed25519_keygen_from_seed(seed, (nuint)seed.Length, out var kp), kp);
    /// <summary>Ed25519 signature. <paramref name="sk"/> is the 64-byte secret, not the seed.</summary>
    public static byte[] Ed25519Sign(byte[] msg, byte[] sk)
        => Take(cipherbird_ed25519_sign(msg, (nuint)msg.Length, sk, (nuint)sk.Length, out var o), o);
    /// <summary>Verify an Ed25519 signature.</summary>
    public static bool Ed25519Verify(byte[] msg, byte[] sig, byte[] pk)
        => Holds(cipherbird_ed25519_verify(msg, (nuint)msg.Length, sig, (nuint)sig.Length, pk, (nuint)pk.Length));

    /// <summary>Ed25519 + ML-DSA-65 keypair: a forgery needs breaking both families.</summary>
    public static (byte[] pub, byte[] sec) HybridSigKeygen() => Keypair(cipherbird_hybrid_sig_keygen(out var kp), kp);
    /// <summary>Hybrid Ed25519 + ML-DSA-65 signature.</summary>
    public static byte[] HybridSigSign(byte[] msg, byte[] sk)
        => Take(cipherbird_hybrid_sig_sign(msg, (nuint)msg.Length, sk, (nuint)sk.Length, out var o), o);
    /// <summary>Verify a hybrid signature; both legs must hold.</summary>
    public static bool HybridSigVerify(byte[] msg, byte[] sig, byte[] pk)
        => Holds(cipherbird_hybrid_sig_verify(msg, (nuint)msg.Length, sig, (nuint)sig.Length, pk, (nuint)pk.Length));

    /// <summary>
    /// Derive a 32-byte key deterministically from a media file; "the file is the key".
    /// Reproducible on any machine; nothing is stored.
    /// </summary>
    /// <remarks>
    /// Uses the deterministic entropy path deliberately: key_from_file mixes in fresh
    /// system entropy and so could never reopen its own envelope.
    /// </remarks>
    public static byte[] KeyFromFileDeterministic(string path)
    {
        Check(cipherbird_entropy_from_file_deterministic(path, out var h));
        try { return Take(cipherbird_entropy_symmetric_key(h, out var o), o); }
        finally { cipherbird_entropy_free(h); }
    }

    /// <summary>Hide <paramref name="payload"/> inside a media carrier.</summary>
    public static void StegoEmbed(string coverPath, byte[] payload, string outputPath)
        => Check(cipherbird_stego_embed(coverPath, payload, (nuint)payload.Length, outputPath));

    /// <summary>Recover a payload hidden by <see cref="StegoEmbed"/>.</summary>
    public static byte[] StegoExtract(string stegoPath) => Take(cipherbird_stego_extract(stegoPath, out var o), o);

    /// <summary>Forward-error-correct <paramref name="data"/> under a <see cref="FecScheme"/>.</summary>
    public static byte[] FecEncode(byte[] data, int scheme)
        => Take(cipherbird_fec_encode(data, (nuint)data.Length, scheme, out var o), o);
    /// <summary>Reverse <see cref="FecEncode"/>, recovering <paramref name="originalLength"/> bytes.</summary>
    public static byte[] FecDecode(byte[] data, int scheme, int originalLength)
        => Take(cipherbird_fec_decode(data, (nuint)data.Length, scheme, (nuint)originalLength, out var o), o);

    /// <summary>Start a <see cref="Recipe"/> at the given profile's settings.</summary>
    public static Recipe NewRecipe(SecurityProfile profile = SecurityProfile.Balanced) => new(profile);

    /// <summary>A <see cref="Recipe"/> using the strongest option at every choice.</summary>
    public static Recipe MaximumSecurity() => new(SecurityProfile.Maximum);
}
