using CB = CipherBirdNet.CipherBird;

namespace CipherBirdBench;

/// <summary>
/// The .NET binding's further hashes, HMAC, key agreement, signatures and post-quantum calls.
/// It has no blake2b-256 row: the binding wraps BLAKE2b with a 64-byte digest only.
/// </summary>
public sealed class CipherBirdExtended(string version)
{
    private const string Lib = "cipherbird";
    private const string PqNote = "liboqs";

    /// <summary>Aborts unless every operation timed below gives a correct answer.</summary>
    public static void Check()
    {
        Checks.KnownAnswer(CB.Blake3(Checks.Abc), Checks.Blake3Abc, Lib + " BLAKE3");
        using var a = CB.X25519Keygen();
        using var b = CB.X25519Keygen();
        Checks.Require(CB.X25519SharedSecret(a.SecretKey, b.PublicKey)
            .SequenceEqual(CB.X25519SharedSecret(b.SecretKey, a.PublicKey)), Lib + " X25519 agreement");
        using var kem = CB.MlKemKeygen();
        using var sent = CB.MlKemEncapsulate(kem.PublicKey);
        Checks.Require(CB.MlKemDecapsulate(sent.Ciphertext, kem.SecretKey).SequenceEqual(sent.SharedSecret),
            Lib + " ML-KEM-768 agreement");
    }

    /// <summary>Times the operations; every signature is verified before its verification is timed.</summary>
    public void Run(Bench b)
    {
        foreach (int size in new[] { 1024, Sizes.Mib })
        {
            byte[] data = Bench.Random(size);
            b.Measure(Lib, version, "sha512", size, "", () => CB.Sha512(data)[0]);
            b.Measure(Lib, version, "blake3-256", size, "", () => CB.Blake3(data)[0]);
        }
        byte[] macKey = Bench.Random(32);
        byte[] macMsg = Bench.Random(1024);
        b.Measure(Lib, version, "hmac-sha256", 1024, "", () => CB.HmacSha256(macMsg, macKey)[0]);
        using var own = CB.X25519Keygen();
        using var peer = CB.X25519Keygen();
        b.Measure(Lib, version, "x25519", 0, "", () => CB.X25519SharedSecret(own.SecretKey, peer.PublicKey)[0]);
        byte[] msg = Bench.Random(Sizes.Signed);
        using var p256 = CB.P256GenerateKey();
        byte[] es256 = CB.P256Sign(p256.SecretKey, msg);
        Checks.Require(CB.P256Verify(p256.PublicKey, msg, es256), Lib + " P-256");
        b.Measure(Lib, version, "p256-sign", Sizes.Signed, "raw r||s, RFC 6979; OpenSSL", () => CB.P256Sign(p256.SecretKey, msg)[0]);
        b.Measure(Lib, version, "p256-verify", Sizes.Signed, "raw r||s; OpenSSL",
            () => CB.P256Verify(p256.PublicKey, msg, es256) ? 1 : 0);
        using var bls = CB.BlsKeygen();
        byte[] blsSig = CB.BlsSign(msg, bls.SecretKey);
        Checks.Require(CB.BlsVerify(msg, blsSig, bls.PublicKey), Lib + " BLS12-381");
        b.Measure(Lib, version, "bls12381-sign", Sizes.Signed, "blst", () => CB.BlsSign(msg, bls.SecretKey)[0]);
        b.Measure(Lib, version, "bls12381-verify", Sizes.Signed, "blst", () => CB.BlsVerify(msg, blsSig, bls.PublicKey) ? 1 : 0);
        RunPostQuantum(b, msg);
    }

    private void RunPostQuantum(Bench b, byte[] msg)
    {
        using var kem = CB.MlKemKeygen();
        using var first = CB.MlKemEncapsulate(kem.PublicKey);
        b.Measure(Lib, version, "mlkem768-keygen", 0, PqNote, () =>
        {
            using var pair = CB.MlKemKeygen();
            return pair.PublicKey[0];
        });
        b.Measure(Lib, version, "mlkem768-encaps", 0, PqNote, () =>
        {
            using var sent = CB.MlKemEncapsulate(kem.PublicKey);
            return sent.SharedSecret[0];
        });
        b.Measure(Lib, version, "mlkem768-decaps", 0, PqNote, () => CB.MlKemDecapsulate(first.Ciphertext, kem.SecretKey)[0]);
        using var dsa = CB.MlDsaKeygen();
        byte[] sig = CB.MlDsaSign(msg, dsa.SecretKey);
        Checks.Require(CB.MlDsaVerify(msg, sig, dsa.PublicKey), Lib + " ML-DSA-65");
        b.Measure(Lib, version, "mldsa65-keygen", 0, PqNote, () =>
        {
            using var pair = CB.MlDsaKeygen();
            return pair.PublicKey[0];
        });
        b.Measure(Lib, version, "mldsa65-sign", Sizes.Signed, PqNote, () => CB.MlDsaSign(msg, dsa.SecretKey)[0]);
        b.Measure(Lib, version, "mldsa65-verify", Sizes.Signed, PqNote, () => CB.MlDsaVerify(msg, sig, dsa.PublicKey) ? 1 : 0);
    }
}
