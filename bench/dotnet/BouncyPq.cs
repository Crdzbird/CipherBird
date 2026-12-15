using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace CipherBirdBench;

/// <summary>BouncyCastle.Cryptography for ML-KEM-768 and ML-DSA-65.</summary>
public sealed class BouncyPq
{
    private const string Lib = BouncySymmetric.Lib;
    private const string Managed = "managed C#";
    private static readonly string Version = BouncySymmetric.Version;
    private static readonly SecureRandom Rng = new();

    private readonly MLKemKeyPairGenerator kemGen = new();
    private readonly MLDsaKeyPairGenerator dsaGen = new();

    /// <summary>Sets up the ML-KEM-768 and ML-DSA-65 key generators.</summary>
    public BouncyPq()
    {
        kemGen.Init(new MLKemKeyGenerationParameters(Rng, MLKemParameters.ml_kem_768));
        dsaGen.Init(new MLDsaKeyGenerationParameters(Rng, MLDsaParameters.ml_dsa_65));
    }

    /// <summary>Both sides of a fresh ML-KEM-768 key pair.</summary>
    public static (MLKemEncapsulator Encapsulator, MLKemDecapsulator Decapsulator) KemPair()
    {
        var kp = new BouncyPq().kemGen.GenerateKeyPair();
        return (Encapsulator(kp), Decapsulator(kp));
    }

    private static MLDsaSigner Dsa() => new(MLDsaParameters.ml_dsa_65, deterministic: false);

    /// <summary>A fresh ciphertext and its shared secret.</summary>
    public static (byte[] ct, byte[] ss) Encapsulate(MLKemEncapsulator e)
    {
        byte[] ct = new byte[e.EncapsulationLength], ss = new byte[e.SecretLength];
        e.Encapsulate(ct, 0, ct.Length, ss, 0, ss.Length);
        return (ct, ss);
    }

    /// <summary>The shared secret in <paramref name="ct"/>.</summary>
    public static byte[] Decapsulate(MLKemDecapsulator d, byte[] ct)
    {
        byte[] ss = new byte[d.SecretLength];
        d.Decapsulate(ct, 0, ct.Length, ss, 0, ss.Length);
        return ss;
    }

    /// <summary>An ML-KEM-768 encapsulator to the public key of <paramref name="kp"/>.</summary>
    public static MLKemEncapsulator Encapsulator(AsymmetricCipherKeyPair kp)
    {
        var e = new MLKemEncapsulator(MLKemParameters.ml_kem_768);
        e.Init(new ParametersWithRandom(kp.Public, Rng));
        return e;
    }

    /// <summary>An ML-KEM-768 decapsulator for <paramref name="kp"/>.</summary>
    public static MLKemDecapsulator Decapsulator(AsymmetricCipherKeyPair kp)
    {
        var d = new MLKemDecapsulator(MLKemParameters.ml_kem_768);
        d.Init(kp.Private);
        return d;
    }

    /// <summary>Aborts unless every operation timed below gives a correct answer.</summary>
    public void Check()
    {
        var kem = kemGen.GenerateKeyPair();
        var (ct, ss) = Encapsulate(Encapsulator(kem));
        Checks.Require(Decapsulate(Decapsulator(kem), ct).SequenceEqual(ss), Lib + " ML-KEM-768 agreement");
        var dsa = dsaGen.GenerateKeyPair();
        byte[] msg = Bench.Random(Sizes.Signed);
        byte[] sig = BouncyAsymmetric.Sign(BouncyAsymmetric.Signer(Dsa(), dsa, true), msg);
        Checks.Require(BouncyAsymmetric.Verify(BouncyAsymmetric.Signer(Dsa(), dsa, false), msg, sig),
            Lib + " ML-DSA-65");
    }

    /// <summary>Times ML-KEM-768 and ML-DSA-65.</summary>
    public void Run(Bench b)
    {
        var kem = kemGen.GenerateKeyPair();
        var encapsulator = Encapsulator(kem);
        var decapsulator = Decapsulator(kem);
        byte[] ct = Encapsulate(encapsulator).ct;
        b.Measure(Lib, Version, "mlkem768-keygen", 0, Managed, () => kemGen.GenerateKeyPair().GetHashCode());
        b.Measure(Lib, Version, "mlkem768-encaps", 0, Managed, () => Encapsulate(encapsulator).ss[0]);
        b.Measure(Lib, Version, "mlkem768-decaps", 0, Managed, () => Decapsulate(decapsulator, ct)[0]);
        var dsa = dsaGen.GenerateKeyPair();
        var s = BouncyAsymmetric.Signer(Dsa(), dsa, true);
        var v = BouncyAsymmetric.Signer(Dsa(), dsa, false);
        byte[] msg = Bench.Random(Sizes.Signed);
        byte[] sig = BouncyAsymmetric.Sign(s, msg);
        b.Measure(Lib, Version, "mldsa65-keygen", 0, Managed, () => dsaGen.GenerateKeyPair().GetHashCode());
        b.Measure(Lib, Version, "mldsa65-sign", Sizes.Signed, Managed, () => BouncyAsymmetric.Sign(s, msg)[0]);
        b.Measure(Lib, Version, "mldsa65-verify", Sizes.Signed, Managed, () => BouncyAsymmetric.Verify(v, msg, sig) ? 1 : 0);
    }
}
