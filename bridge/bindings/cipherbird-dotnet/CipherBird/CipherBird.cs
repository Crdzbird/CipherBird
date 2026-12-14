using System.Runtime.InteropServices;

namespace CipherBirdNet;

[StructLayout(LayoutKind.Sequential)]
internal struct CryptoBuffer { public IntPtr data; public nuint len; }

[StructLayout(LayoutKind.Sequential)]
internal struct CryptoKeyPair { public CryptoBuffer public_key; public CryptoBuffer secret_key; }

[StructLayout(LayoutKind.Sequential)]
internal struct CryptoKemEncapsResult { public CryptoBuffer ciphertext; public CryptoBuffer shared_secret; }

[StructLayout(LayoutKind.Sequential)]
internal struct CryptoBufferResult { public CryptoBuffer buf; public IntPtr error; }

[StructLayout(LayoutKind.Sequential)]
internal struct CryptoResult { public int ok; public IntPtr error; }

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
    [DllImport(Lib)] private static extern CryptoBufferResult cipherbird_sha256(byte[] msg, nuint len);
    [DllImport(Lib)] private static extern CryptoKeyPair cipherbird_hybrid_kem_keygen();
    [DllImport(Lib)] private static extern CryptoKemEncapsResult cipherbird_hybrid_kem_encapsulate(byte[] pk, nuint len, out IntPtr err);
    [DllImport(Lib)] private static extern CryptoBufferResult cipherbird_hybrid_kem_decapsulate(byte[] ct, nuint ctLen, byte[] sk, nuint skLen);
    [DllImport(Lib)] private static extern void cipherbird_buffer_free(ref CryptoBuffer buf);
    [DllImport(Lib)] private static extern void cipherbird_keypair_free(ref CryptoKeyPair kp);
    [DllImport(Lib)] private static extern void cipherbird_kem_encaps_free(ref CryptoKemEncapsResult r);
    [DllImport(Lib)] private static extern void cipherbird_str_free(IntPtr s);
    [DllImport(Lib)] private static extern CryptoBufferResult cipherbird_random_bytes(nuint n);

    /* Primitives the composable Recipe pipeline is built from. */
    [DllImport(Lib)] private static extern CryptoBufferResult cipherbird_argon2id_derive(
        byte[] passwordZ, byte[] salt, nuint saltLen, nuint keyLen, ulong ops, nuint memoryBytes);
    [DllImport(Lib)] private static extern CryptoBufferResult cipherbird_hkdf_derive(
        byte[] ikm, nuint ikmLen, byte[] salt, nuint saltLen, byte[] info, nuint infoLen, nuint outLen);
    [DllImport(Lib)] private static extern CryptoBufferResult cipherbird_xchacha20_encrypt(byte[] pt, nuint ptLen, byte[] k, nuint kLen, byte[] aad, nuint aadLen);
    [DllImport(Lib)] private static extern CryptoBufferResult cipherbird_xchacha20_decrypt(byte[] ct, nuint ctLen, byte[] k, nuint kLen, byte[] aad, nuint aadLen);
    [DllImport(Lib)] private static extern CryptoBufferResult cipherbird_aes256gcm_encrypt(byte[] pt, nuint ptLen, byte[] k, nuint kLen, byte[] aad, nuint aadLen);
    [DllImport(Lib)] private static extern CryptoBufferResult cipherbird_aes256gcm_decrypt(byte[] ct, nuint ctLen, byte[] k, nuint kLen, byte[] aad, nuint aadLen);
    [DllImport(Lib)] private static extern CryptoBufferResult cipherbird_committing_encrypt(byte[] pt, nuint ptLen, byte[] k, nuint kLen, byte[] aad, nuint aadLen);
    [DllImport(Lib)] private static extern CryptoBufferResult cipherbird_committing_decrypt(byte[] ct, nuint ctLen, byte[] k, nuint kLen, byte[] aad, nuint aadLen);
    [DllImport(Lib)] private static extern CryptoBufferResult cipherbird_molecular_seal_with_key(byte[] pt, nuint ptLen, byte[] k, nuint kLen, byte[] aad, nuint aadLen);
    [DllImport(Lib)] private static extern CryptoBufferResult cipherbird_molecular_open_with_key(byte[] ct, nuint ctLen, byte[] k, nuint kLen, byte[] aad, nuint aadLen);
    [DllImport(Lib)] private static extern CryptoKeyPair cipherbird_ed25519_keygen();
    [DllImport(Lib)] private static extern CryptoKeyPair cipherbird_ed25519_keygen_from_seed(byte[] seed, nuint len);
    [DllImport(Lib)] private static extern CryptoBufferResult cipherbird_ed25519_sign(byte[] msg, nuint msgLen, byte[] sk, nuint skLen);
    [DllImport(Lib)] private static extern int cipherbird_ed25519_verify(byte[] msg, nuint msgLen, byte[] sig, nuint sigLen, byte[] pk, nuint pkLen);
    [DllImport(Lib)] private static extern CryptoKeyPair cipherbird_hybrid_sig_keygen();
    [DllImport(Lib)] private static extern CryptoBufferResult cipherbird_hybrid_sig_sign(byte[] msg, nuint msgLen, byte[] sk, nuint skLen);
    [DllImport(Lib)] private static extern int cipherbird_hybrid_sig_verify(byte[] msg, nuint msgLen, byte[] sig, nuint sigLen, byte[] pk, nuint pkLen);
    [DllImport(Lib)] private static extern IntPtr cipherbird_entropy_from_file_deterministic(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string path, out IntPtr err);
    [DllImport(Lib)] private static extern CryptoBufferResult cipherbird_entropy_symmetric_key(IntPtr h);
    [DllImport(Lib)] private static extern void cipherbird_entropy_free(IntPtr h);
    [DllImport(Lib)] private static extern CryptoResult cipherbird_stego_embed(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string cover, byte[] payload, nuint len,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string outPath);
    [DllImport(Lib)] private static extern CryptoBufferResult cipherbird_stego_extract(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string path);
    [DllImport(Lib)] private static extern CryptoBufferResult cipherbird_fec_encode(byte[] data, nuint len, int scheme);
    [DllImport(Lib)] private static extern CryptoBufferResult cipherbird_fec_decode(byte[] data, nuint len, int scheme, nuint originalLen);

    private static byte[] Read(CryptoBuffer b)
    {
        if (b.data == IntPtr.Zero || b.len == 0) return Array.Empty<byte>();
        var outBytes = new byte[(int)b.len];
        Marshal.Copy(b.data, outBytes, 0, (int)b.len);
        return outBytes;
    }
    private static byte[] Consume(CryptoBufferResult r)
    {
        /*
         * An error is reported alongside an empty buffer; surface it rather than
         * silently returning nothing.
         */
        if ((r.buf.data == IntPtr.Zero || r.buf.len == 0) && r.error != IntPtr.Zero)
        {
            var msg = Marshal.PtrToStringUTF8(r.error) ?? "cipherbird: unknown error";
            cipherbird_str_free(r.error);
            throw new CipherBirdException(msg);
        }
        var outBytes = Read(r.buf);
        var buf = r.buf; cipherbird_buffer_free(ref buf);
        return outBytes;
    }

    private static (byte[] pub, byte[] sec) Keypair(CryptoKeyPair kp)
    {
        var pub = Read(kp.public_key); var sec = Read(kp.secret_key);
        cipherbird_keypair_free(ref kp);
        return (pub, sec);
    }

    /// <summary>Initializes the engine; call it once before any other function.</summary>
    public static void Init() { if (cipherbird_init() != 0) throw new CipherBirdException("cipherbird: engine initialization failed"); }

    /// <summary>The engine version, MAJOR.MINOR.PATCH.</summary>
    public static string Version() => Marshal.PtrToStringUTF8(cipherbird_version()) ?? "";

    /// <summary>The engine's C ABI version, (major &lt;&lt; 16) | minor.</summary>
    public static uint AbiVersion() => cipherbird_abi_version();

    /// <summary>The algorithm families the loaded engine was built with.</summary>
    public static EngineFeature Features() => (EngineFeature)cipherbird_features();

    /// <summary>True when the loaded engine was built with every family in <paramref name="feature"/>.</summary>
    public static bool Has(EngineFeature feature) => (Features() & feature) == feature;

    public static byte[] Sha256(byte[] msg) => Consume(cipherbird_sha256(msg, (nuint)msg.Length));

    public static (byte[] pub, byte[] sec) HybridKemKeygen()
    {
        var kp = cipherbird_hybrid_kem_keygen();
        var pub = Read(kp.public_key); var sec = Read(kp.secret_key);
        cipherbird_keypair_free(ref kp);
        return (pub, sec);
    }
    public static (byte[] ct, byte[] ss) HybridKemEncapsulate(byte[] pk)
    {
        var r = cipherbird_hybrid_kem_encapsulate(pk, (nuint)pk.Length, out _);
        var ct = Read(r.ciphertext); var ss = Read(r.shared_secret);
        cipherbird_kem_encaps_free(ref r);
        return (ct, ss);
    }
    public static byte[] HybridKemDecapsulate(byte[] ct, byte[] sk)
        => Consume(cipherbird_hybrid_kem_decapsulate(ct, (nuint)ct.Length, sk, (nuint)sk.Length));

    /* Primitives used by Recipe */

    /// <summary><paramref name="n"/> cryptographically secure random bytes.</summary>
    public static byte[] RandomBytes(int n) => Consume(cipherbird_random_bytes((nuint)n));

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
        try { return Consume(cipherbird_argon2id_derive(z, salt, (nuint)salt.Length, (nuint)keyLen, ops, (nuint)memoryBytes)); }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(z); }
    }

    /// <summary>One-shot HKDF: extract + expand to <paramref name="outLen"/> bytes.</summary>
    public static byte[] HkdfDerive(byte[] ikm, byte[] salt, byte[] info, int outLen)
        => Consume(cipherbird_hkdf_derive(ikm, (nuint)ikm.Length, salt, (nuint)salt.Length,
                                         info, (nuint)info.Length, (nuint)outLen));

    /// <summary>XChaCha20-Poly1305 AEAD encryption.</summary>
    public static byte[] XChaCha20Encrypt(byte[] pt, byte[] key, byte[] aad)
        => Consume(cipherbird_xchacha20_encrypt(pt, (nuint)pt.Length, key, (nuint)key.Length, aad, (nuint)aad.Length));
    /// <summary>XChaCha20-Poly1305 AEAD decryption. Fails closed.</summary>
    public static byte[] XChaCha20Decrypt(byte[] ct, byte[] key, byte[] aad)
        => Consume(cipherbird_xchacha20_decrypt(ct, (nuint)ct.Length, key, (nuint)key.Length, aad, (nuint)aad.Length));
    /// <summary>AES-256-GCM AEAD encryption.</summary>
    public static byte[] Aes256GcmEncrypt(byte[] pt, byte[] key, byte[] aad)
        => Consume(cipherbird_aes256gcm_encrypt(pt, (nuint)pt.Length, key, (nuint)key.Length, aad, (nuint)aad.Length));
    /// <summary>AES-256-GCM AEAD decryption. Fails closed.</summary>
    public static byte[] Aes256GcmDecrypt(byte[] ct, byte[] key, byte[] aad)
        => Consume(cipherbird_aes256gcm_decrypt(ct, (nuint)ct.Length, key, (nuint)key.Length, aad, (nuint)aad.Length));
    /// <summary>Key-committing AEAD (UtC): binds the ciphertext to exactly one key.</summary>
    public static byte[] CommittingEncrypt(byte[] pt, byte[] key, byte[] aad)
        => Consume(cipherbird_committing_encrypt(pt, (nuint)pt.Length, key, (nuint)key.Length, aad, (nuint)aad.Length));
    /// <summary>Key-committing AEAD decryption. Fails closed.</summary>
    public static byte[] CommittingDecrypt(byte[] ct, byte[] key, byte[] aad)
        => Consume(cipherbird_committing_decrypt(ct, (nuint)ct.Length, key, (nuint)key.Length, aad, (nuint)aad.Length));
    /// <summary>MolecularVault cascade under a raw 32-byte master key.</summary>
    public static byte[] MolecularSealWithKey(byte[] pt, byte[] key, byte[] aad)
        => Consume(cipherbird_molecular_seal_with_key(pt, (nuint)pt.Length, key, (nuint)key.Length, aad, (nuint)aad.Length));
    /// <summary>Open a MolecularVault envelope. Fails closed.</summary>
    public static byte[] MolecularOpenWithKey(byte[] ct, byte[] key, byte[] aad)
        => Consume(cipherbird_molecular_open_with_key(ct, (nuint)ct.Length, key, (nuint)key.Length, aad, (nuint)aad.Length));

    /// <summary>Ed25519 keypair from the OS CSPRNG.</summary>
    public static (byte[] pub, byte[] sec) Ed25519Keygen() => Keypair(cipherbird_ed25519_keygen());
    /// <summary>Ed25519 keypair derived deterministically from a 32-byte seed.</summary>
    public static (byte[] pub, byte[] sec) Ed25519KeygenFromSeed(byte[] seed)
        => Keypair(cipherbird_ed25519_keygen_from_seed(seed, (nuint)seed.Length));
    /// <summary>Ed25519 signature. <paramref name="sk"/> is the 64-byte secret, not the seed.</summary>
    public static byte[] Ed25519Sign(byte[] msg, byte[] sk)
        => Consume(cipherbird_ed25519_sign(msg, (nuint)msg.Length, sk, (nuint)sk.Length));
    /// <summary>Verify an Ed25519 signature.</summary>
    public static bool Ed25519Verify(byte[] msg, byte[] sig, byte[] pk)
        => cipherbird_ed25519_verify(msg, (nuint)msg.Length, sig, (nuint)sig.Length, pk, (nuint)pk.Length) == 1;

    /// <summary>Ed25519 + ML-DSA-65 keypair: a forgery needs breaking both families.</summary>
    public static (byte[] pub, byte[] sec) HybridSigKeygen() => Keypair(cipherbird_hybrid_sig_keygen());
    /// <summary>Hybrid Ed25519 + ML-DSA-65 signature.</summary>
    public static byte[] HybridSigSign(byte[] msg, byte[] sk)
        => Consume(cipherbird_hybrid_sig_sign(msg, (nuint)msg.Length, sk, (nuint)sk.Length));
    /// <summary>Verify a hybrid signature; both legs must hold.</summary>
    public static bool HybridSigVerify(byte[] msg, byte[] sig, byte[] pk)
        => cipherbird_hybrid_sig_verify(msg, (nuint)msg.Length, sig, (nuint)sig.Length, pk, (nuint)pk.Length) == 1;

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
        var h = cipherbird_entropy_from_file_deterministic(path, out var err);
        if (err != IntPtr.Zero)
        {
            var msg = Marshal.PtrToStringUTF8(err) ?? "cipherbird: entropy error";
            cipherbird_str_free(err);
            throw new CipherBirdException(msg);
        }
        if (h == IntPtr.Zero) throw new CipherBirdException("cipherbird: entropy handle allocation failed");
        try { return Consume(cipherbird_entropy_symmetric_key(h)); }
        finally { cipherbird_entropy_free(h); }
    }

    /// <summary>Hide <paramref name="payload"/> inside a media carrier.</summary>
    public static void StegoEmbed(string coverPath, byte[] payload, string outputPath)
    {
        var r = cipherbird_stego_embed(coverPath, payload, (nuint)payload.Length, outputPath);
        if (r.ok == 1) return;
        var msg = r.error != IntPtr.Zero ? Marshal.PtrToStringUTF8(r.error) ?? "stego embed failed" : "stego embed failed";
        if (r.error != IntPtr.Zero) cipherbird_str_free(r.error);
        throw new CipherBirdException(msg);
    }

    /// <summary>Recover a payload hidden by <see cref="StegoEmbed"/>.</summary>
    public static byte[] StegoExtract(string stegoPath) => Consume(cipherbird_stego_extract(stegoPath));

    /// <summary>Forward-error-correct <paramref name="data"/> under a <see cref="FecScheme"/>.</summary>
    public static byte[] FecEncode(byte[] data, int scheme)
        => Consume(cipherbird_fec_encode(data, (nuint)data.Length, scheme));
    /// <summary>Reverse <see cref="FecEncode"/>, recovering <paramref name="originalLength"/> bytes.</summary>
    public static byte[] FecDecode(byte[] data, int scheme, int originalLength)
        => Consume(cipherbird_fec_decode(data, (nuint)data.Length, scheme, (nuint)originalLength));

    /// <summary>Start a <see cref="Recipe"/> at the given profile's settings.</summary>
    public static Recipe NewRecipe(SecurityProfile profile = SecurityProfile.Balanced) => new(profile);

    /// <summary>A <see cref="Recipe"/> using the strongest option at every choice.</summary>
    public static Recipe MaximumSecurity() => new(SecurityProfile.Maximum);
}

/// <summary>An error reported by the native library or by recipe validation.</summary>
public sealed class CipherBirdException : Exception
{
    /// <summary>Create an exception with the given message.</summary>
    public CipherBirdException(string message) : base(message) { }
}
