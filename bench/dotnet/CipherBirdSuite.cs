using System.Reflection;
using CB = CipherBirdNet.CipherBird;

namespace CipherBirdBench;

/// <summary>CipherBird through the .NET binding (P/Invoke, CipherBirdNet.CipherBird).</summary>
public sealed class CipherBirdSuite
{
    private const string Lib = "cipherbird";
    private const string NonceNote =
        "the binding draws a random nonce in the engine per call and returns nonce||ciphertext||tag";
    private static readonly byte[] NoAad = [];

    private readonly string version;

    /// <summary>The versions of the binding and the engine, as the records name them.</summary>
    public string Version => version;

    /// <summary>Loads the engine CIPHERBIRD_LIBRARY names.</summary>
    public CipherBirdSuite()
    {
        CB.Init();
        string binding = typeof(CB).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()!
            .InformationalVersion.Split('+')[0];
        version = binding + " (engine " + CB.Version() + ")";
    }

    /// <summary>Aborts unless every operation timed below gives a correct answer.</summary>
    public void Check()
    {
        Checks.KnownAnswer(CB.Sha256(Checks.Abc), Checks.Sha256Abc, Lib + " SHA-256");
        byte[] key = Bench.Random(32);
        byte[] msg = Bench.Random(1000);
        Checks.Require(CB.XChaCha20Decrypt(CB.XChaCha20Encrypt(msg, key, NoAad), key, NoAad).SequenceEqual(msg),
            Lib + " XChaCha20-Poly1305 round trip");
        Checks.Require(CB.Aes256GcmDecrypt(CB.Aes256GcmEncrypt(msg, key, NoAad), key, NoAad).SequenceEqual(msg),
            Lib + " AES-256-GCM round trip");
        using var ed = CB.Ed25519Keygen();
        Checks.Require(CB.Ed25519Verify(msg, CB.Ed25519Sign(msg, ed.SecretKey), ed.PublicKey), Lib + " Ed25519 sign and verify");
        using var kem = CB.HybridKemKeygen();
        using var enc = CB.HybridKemEncapsulate(kem.PublicKey);
        Checks.Require(CB.HybridKemDecapsulate(enc.Ciphertext, kem.SecretKey).SequenceEqual(enc.SharedSecret),
            Lib + " hybrid KEM agreement");
    }

    /// <summary>The Argon2id key for <paramref name="salt"/>, for the cross-library check.</summary>
    public static byte[] Argon2id(byte[] salt) => CB.Argon2idDerive(Checks.Password, salt, Sizes.Key, 3, 65536UL * 1024);

    /// <summary>Times every operation the binding wraps.</summary>
    public void Run(Bench b)
    {
        foreach (int size in Sizes.SmallToLarge)
        {
            byte[] msg = Bench.Random(size);
            b.Measure(Lib, version, "sha256", size, "", () => CB.Sha256(msg)[0]);
        }
        byte[] key = Bench.Random(32);
        foreach (int size in Sizes.SmallToLarge)
        {
            byte[] msg = Bench.Random(size);
            b.Measure(Lib, version, "xchacha20poly1305", size, NonceNote, () => CB.XChaCha20Encrypt(msg, key, NoAad).Length);
            b.Measure(Lib, version, "aes256gcm", size, NonceNote + "; hardware AES",
                () => CB.Aes256GcmEncrypt(msg, key, NoAad).Length);
        }
        byte[] sealedBox = CB.Aes256GcmEncrypt(Bench.Random(Sizes.Mib), key, NoAad);
        b.Measure(Lib, version, "aes256gcm-open", Sizes.Mib, "", () => CB.Aes256GcmDecrypt(sealedBox, key, NoAad)[0]);
        byte[] signed = Bench.Random(Sizes.Signed);
        using var ed = CB.Ed25519Keygen();
        byte[] sig = CB.Ed25519Sign(signed, ed.SecretKey);
        b.Measure(Lib, version, "ed25519-keygen", 0, "", () =>
        {
            using var pair = CB.Ed25519Keygen();
            return pair.PublicKey[0];
        });
        b.Measure(Lib, version, "ed25519-sign", Sizes.Signed, "", () => CB.Ed25519Sign(signed, ed.SecretKey)[0]);
        b.Measure(Lib, version, "ed25519-verify", Sizes.Signed, "", () => CB.Ed25519Verify(signed, sig, ed.PublicKey) ? 1 : 0);
        using var kem = CB.HybridKemKeygen();
        b.Measure(Lib, version, "hybrid-kem-x25519-mlkem768", 0, "CipherBird combiner, not X-Wing", () =>
        {
            using var sent = CB.HybridKemEncapsulate(kem.PublicKey);
            return CB.HybridKemDecapsulate(sent.Ciphertext, kem.SecretKey)[0];
        });
        byte[] salt = Bench.Random(16);
        b.Measure(Lib, version, "argon2id", Sizes.Key, "libsodium", () => Argon2id(salt)[0]);
    }
}
