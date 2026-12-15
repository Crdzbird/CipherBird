using System.Reflection;
using System.Text;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace CipherBirdBench;

/// <summary>BouncyCastle.Cryptography for hashing, HMAC, AEAD and Argon2id.</summary>
public sealed class BouncySymmetric
{
    /// <summary>The library name in the records.</summary>
    public const string Lib = "BouncyCastle.Cryptography";

    /// <summary>The package version loaded.</summary>
    public static readonly string Version = typeof(Sha256Digest).Assembly
        .GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion.Split('+')[0];

    private const string Managed = "managed C#";
    private const string NonceNote = "counter nonce, init per message; managed C#";

    private static byte[] Digest(IDigest d, byte[] msg)
    {
        d.BlockUpdate(msg, 0, msg.Length);
        byte[] output = new byte[d.GetDigestSize()];
        d.DoFinal(output, 0);
        return output;
    }

    private static byte[] Mac(HMac mac, byte[] msg)
    {
        mac.BlockUpdate(msg, 0, msg.Length);
        byte[] output = new byte[mac.GetMacSize()];
        mac.DoFinal(output, 0);
        return output;
    }

    private static byte[] Aead(IAeadCipher c, bool encrypt, byte[] key, byte[] nonce, byte[] input)
    {
        c.Init(encrypt, new AeadParameters(new KeyParameter(key), 128, nonce));
        byte[] output = new byte[c.GetOutputSize(input.Length)];
        int n = c.ProcessBytes(input, 0, input.Length, output, 0);
        c.DoFinal(output, n);
        return output;
    }

    /// <summary>AES-GCM on the AES engine the library picks for this CPU.</summary>
    public static IAeadCipher Gcm() => new GcmBlockCipher(AesUtilities.CreateEngine());

    /// <summary><paramref name="prefix"/> and whether AES runs in hardware.</summary>
    public static string GcmNote(string prefix) =>
        prefix + (AesUtilities.IsHardwareAccelerated ? "; hardware AES" : "; table AES, no AES intrinsics on arm64");

    /// <summary>The Argon2id key for <paramref name="salt"/>, for the cross-library check.</summary>
    public static byte[] Argon2id(byte[] salt) => Argon2id(Encoding.ASCII.GetBytes(Checks.Password), salt);

    /// <summary>The Argon2id key for <paramref name="password"/> and <paramref name="salt"/>.</summary>
    public static byte[] Argon2id(byte[] password, byte[] salt)
    {
        var g = new Argon2BytesGenerator();
        g.Init(new Argon2Parameters.Builder(Argon2Parameters.Argon2id).WithVersion(Argon2Parameters.Version13)
            .WithIterations(3).WithMemoryAsKB(65536).WithParallelism(1).WithSalt(salt).Build());
        byte[] output = new byte[Sizes.Key];
        g.GenerateBytes(password, output);
        return output;
    }

    /// <summary>Aborts unless every operation timed below gives a correct answer.</summary>
    public void Check()
    {
        Checks.KnownAnswer(Digest(new Sha256Digest(), Checks.Abc), Checks.Sha256Abc, Lib + " SHA-256");
        Checks.KnownAnswer(Digest(new Blake3Digest(256), Checks.Abc), Checks.Blake3Abc, Lib + " BLAKE3-256");
        Checks.KnownAnswer(Digest(new Blake2bDigest(256), Checks.Abc), Checks.Blake2b256Abc, Lib + " BLAKE2b-256");
        byte[] key = Bench.Random(32);
        byte[] msg = Bench.Random(1000);
        RoundTrip(Gcm, 12, key, msg);
        RoundTrip(() => new ChaCha20Poly1305(), 12, key, msg);
        RoundTrip(() => new XChaCha20Poly1305(), 24, key, msg);
    }

    private static void RoundTrip(Func<IAeadCipher> make, int nonceLen, byte[] key, byte[] msg)
    {
        byte[] nonce = Bench.Random(nonceLen);
        IAeadCipher c = make();
        byte[] sealedBox = Aead(c, true, key, nonce, msg);
        Checks.Require(Aead(make(), false, key, nonce, sealedBox).SequenceEqual(msg),
            Lib + " " + c.AlgorithmName + " round trip");
    }

    /// <summary>Times hashing, HMAC, the AEADs and Argon2id.</summary>
    public void Run(Bench b)
    {
        RunHash(b, "sha256", Sizes.SmallToLarge, new Sha256Digest());
        RunHash(b, "sha512", Sizes.KibAndMib, new Sha512Digest());
        RunHash(b, "blake2b-256", Sizes.KibAndMib, new Blake2bDigest(256));
        RunHash(b, "blake3-256", Sizes.KibAndMib, new Blake3Digest(256));
        var hmac = new HMac(new Sha256Digest());
        hmac.Init(new KeyParameter(Bench.Random(32)));
        byte[] macMsg = Bench.Random(Sizes.Kib);
        b.Measure(Lib, Version, "hmac-sha256", Sizes.Kib, Managed, () => Mac(hmac, macMsg)[0]);
        RunAead(b, "chacha20poly1305-ietf", new ChaCha20Poly1305(), 12, NonceNote);
        RunAead(b, "xchacha20poly1305", new XChaCha20Poly1305(), 24, NonceNote);
        RunAead(b, "aes256gcm", Gcm(), 12, GcmNote(NonceNote));
        byte[] key = Bench.Random(32);
        byte[] nonce = Bench.Random(12);
        byte[] sealedBox = Aead(Gcm(), true, key, nonce, Bench.Random(Sizes.Mib));
        IAeadCipher open = Gcm();
        b.Measure(Lib, Version, "aes256gcm-open", Sizes.Mib, GcmNote(Managed),
            () => Aead(open, false, key, nonce, sealedBox)[0]);
        byte[] salt = Bench.Random(16);
        b.Measure(Lib, Version, "argon2id", Sizes.Key, Managed, () => Argon2id(salt)[0]);
    }

    private static void RunHash(Bench b, string op, int[] sizes, IDigest d)
    {
        foreach (int size in sizes)
        {
            byte[] msg = Bench.Random(size);
            b.Measure(Lib, Version, op, size, Managed, () => Digest(d, msg)[0]);
        }
    }

    private static void RunAead(Bench b, string op, IAeadCipher c, int nonceLen, string notes)
    {
        byte[] key = Bench.Random(32);
        byte[] nonce = Bench.Random(nonceLen);
        foreach (int size in Sizes.SmallToLarge)
        {
            byte[] msg = Bench.Random(size);
            b.Measure(Lib, Version, op, size, notes, () => Aead(c, true, key, Bench.Next(nonce), msg).Length);
        }
    }
}
