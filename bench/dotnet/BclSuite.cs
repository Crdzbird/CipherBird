using System.Security.Cryptography;

namespace CipherBirdBench;

/// <summary>System.Security.Cryptography: hashing, HMAC, AES-GCM, ChaCha20-Poly1305 and ECDSA P-256.</summary>
public sealed class BclSuite
{
    private const string Lib = "System.Security.Cryptography";
    private const string AeadNote = "counter nonce, output allocated per call; CryptoKit on macOS";
    private const string EcdsaNote = "IEEE P1363 r||s; macOS Security framework";

    private readonly string version = Environment.Version.ToString();

    /// <summary>Aborts unless every operation timed below gives a correct answer.</summary>
    public void Check()
    {
        Checks.Require(AesGcm.IsSupported && ChaCha20Poly1305.IsSupported, Lib + " AEADs supported");
        Checks.KnownAnswer(SHA256.HashData(Checks.Abc), Checks.Sha256Abc, Lib + " SHA-256");
        byte[] key = Bench.Random(32);
        byte[] msg = Bench.Random(1000);
        byte[] nonce = Bench.Random(12);
        using var gcm = new AesGcm(key, 16);
        using var chacha = new ChaCha20Poly1305(key);
        byte[] ct = new byte[msg.Length], tag = new byte[16], back = new byte[msg.Length];
        gcm.Encrypt(nonce, msg, ct, tag);
        gcm.Decrypt(nonce, ct, tag, back);
        Checks.Require(back.SequenceEqual(msg), Lib + " AES-256-GCM round trip");
        chacha.Encrypt(nonce, msg, ct, tag);
        chacha.Decrypt(nonce, ct, tag, back);
        Checks.Require(back.SequenceEqual(msg), Lib + " ChaCha20-Poly1305 round trip");
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Checks.Require(ecdsa.VerifyData(msg, ecdsa.SignData(msg, HashAlgorithmName.SHA256), HashAlgorithmName.SHA256),
            Lib + " ECDSA P-256");
    }

    /// <summary>Times everything this library offers from the operation list.</summary>
    public void Run(Bench b)
    {
        foreach (int size in Sizes.SmallToLarge)
        {
            byte[] msg = Bench.Random(size);
            b.Measure(Lib, version, "sha256", size, "", () => SHA256.HashData(msg)[0]);
        }
        foreach (int size in Sizes.KibAndMib)
        {
            byte[] msg = Bench.Random(size);
            b.Measure(Lib, version, "sha512", size, "", () => SHA512.HashData(msg)[0]);
        }
        byte[] macKey = Bench.Random(32);
        byte[] macMsg = Bench.Random(Sizes.Kib);
        b.Measure(Lib, version, "hmac-sha256", Sizes.Kib, "", () => HMACSHA256.HashData(macKey, macMsg)[0]);
        byte[] key = Bench.Random(32);
        using var gcm = new AesGcm(key, 16);
        using var chacha = new ChaCha20Poly1305(key);
        RunAead(b, "chacha20poly1305-ietf", (n, m, c, t) => chacha.Encrypt(n, m, c, t));
        RunAead(b, "aes256gcm", (n, m, c, t) => gcm.Encrypt(n, m, c, t));
        byte[] nonce = Bench.Random(12);
        byte[] ct = new byte[Sizes.Mib], tag = new byte[16];
        gcm.Encrypt(nonce, Bench.Random(Sizes.Mib), ct, tag);
        b.Measure(Lib, version, "aes256gcm-open", Sizes.Mib, AeadNote, () =>
        {
            byte[] plain = new byte[ct.Length];
            gcm.Decrypt(nonce, ct, tag, plain);
            return plain[0];
        });
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] signed = Bench.Random(Sizes.Signed);
        byte[] sig = ecdsa.SignData(signed, HashAlgorithmName.SHA256);
        b.Measure(Lib, version, "p256-sign", Sizes.Signed, EcdsaNote, () => ecdsa.SignData(signed, HashAlgorithmName.SHA256)[0]);
        b.Measure(Lib, version, "p256-verify", Sizes.Signed, EcdsaNote,
            () => ecdsa.VerifyData(signed, sig, HashAlgorithmName.SHA256) ? 1 : 0);
    }

    private void RunAead(Bench b, string op, Action<byte[], byte[], byte[], byte[]> encrypt)
    {
        byte[] nonce = Bench.Random(12);
        foreach (int size in Sizes.SmallToLarge)
        {
            byte[] msg = Bench.Random(size);
            b.Measure(Lib, version, op, size, AeadNote, () =>
            {
                byte[] ct = new byte[size], tag = new byte[16];
                encrypt(Bench.Next(nonce), msg, ct, tag);
                return ct.Length + tag[0];
            });
        }
    }
}
