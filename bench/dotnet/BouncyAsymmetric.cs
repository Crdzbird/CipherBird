using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.EC;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace CipherBirdBench;

/// <summary>BouncyCastle.Cryptography for Ed25519, X25519 and ECDSA (P-256 and secp256k1).</summary>
public sealed class BouncyAsymmetric
{
    private const string Lib = BouncySymmetric.Lib;
    private const string Managed = "managed C#";
    private const string EcdsaNote = "RFC 6979 nonces; managed C#";
    private static readonly string Version = BouncySymmetric.Version;
    private static readonly SecureRandom Rng = new();

    /// <summary><paramref name="msg"/> signed with a signer set up for signing.</summary>
    public static byte[] Sign(ISigner s, byte[] msg)
    {
        s.BlockUpdate(msg, 0, msg.Length);
        return s.GenerateSignature();
    }

    /// <summary>True when <paramref name="sig"/> verifies under a signer set up for verifying.</summary>
    public static bool Verify(ISigner s, byte[] msg, byte[] sig)
    {
        s.BlockUpdate(msg, 0, msg.Length);
        return s.VerifySignature(sig);
    }

    /// <summary>A signer for <paramref name="kp"/>, set up to sign or to verify.</summary>
    public static ISigner Signer(ISigner s, AsymmetricCipherKeyPair kp, bool forSigning)
    {
        s.Init(forSigning, forSigning ? kp.Private : kp.Public);
        return s;
    }

    /// <summary>A generator of Ed25519 key pairs.</summary>
    public static IAsymmetricCipherKeyPairGenerator Ed25519Generator()
    {
        var g = new Ed25519KeyPairGenerator();
        g.Init(new Ed25519KeyGenerationParameters(Rng));
        return g;
    }

    private static AsymmetricCipherKeyPair X25519Keys()
    {
        var g = new X25519KeyPairGenerator();
        g.Init(new X25519KeyGenerationParameters(Rng));
        return g.GenerateKeyPair();
    }

    /// <summary>A key pair on <paramref name="curve"/>.</summary>
    public static AsymmetricCipherKeyPair EcKeys(string curve)
    {
        var g = new ECKeyPairGenerator();
        g.Init(new ECKeyGenerationParameters(new ECDomainParameters(CustomNamedCurves.GetByName(curve)), Rng));
        return g.GenerateKeyPair();
    }

    private static ECDsaSigner Ecdsa(AsymmetricCipherKeyPair kp, bool forSigning)
    {
        var s = new ECDsaSigner(new HMacDsaKCalculator(new Sha256Digest()));
        s.Init(forSigning, forSigning ? kp.Private : kp.Public);
        return s;
    }

    private static byte[] Sha256(byte[] msg) => DigestUtilities.CalculateDigest("SHA-256", msg);

    private static byte[] Agree(AsymmetricCipherKeyPair own, AsymmetricCipherKeyPair peer)
    {
        var a = new X25519Agreement();
        a.Init(own.Private);
        byte[] output = new byte[a.AgreementSize];
        a.CalculateAgreement(peer.Public, output, 0);
        return output;
    }

    /// <summary>Aborts unless every operation timed below gives a correct answer.</summary>
    public void Check()
    {
        byte[] msg = Bench.Random(Sizes.Signed);
        var ed = Ed25519Generator().GenerateKeyPair();
        Checks.Require(Verify(Signer(new Ed25519Signer(), ed, false), msg, Sign(Signer(new Ed25519Signer(), ed, true), msg)),
            Lib + " Ed25519");
        foreach (string curve in new[] { "secp256r1", "secp256k1" })
        {
            var kp = EcKeys(curve);
            var rs = Ecdsa(kp, true).GenerateSignature(Sha256(msg));
            Checks.Require(Ecdsa(kp, false).VerifySignature(Sha256(msg), rs[0], rs[1]), Lib + " ECDSA " + curve);
        }
        var a = X25519Keys();
        var c = X25519Keys();
        Checks.Require(Agree(a, c).SequenceEqual(Agree(c, a)), Lib + " X25519 agreement");
    }

    /// <summary>Times Ed25519, X25519, ECDSA P-256 and secp256k1.</summary>
    public void Run(Bench b)
    {
        byte[] msg = Bench.Random(Sizes.Signed);
        var edGen = Ed25519Generator();
        var ed = edGen.GenerateKeyPair();
        var edSign = Signer(new Ed25519Signer(), ed, true);
        var edVerify = Signer(new Ed25519Signer(), ed, false);
        byte[] edSig = Sign(edSign, msg);
        b.Measure(Lib, Version, "ed25519-keygen", 0, Managed, () => edGen.GenerateKeyPair().GetHashCode());
        b.Measure(Lib, Version, "ed25519-sign", Sizes.Signed, Managed, () => Sign(edSign, msg)[0]);
        b.Measure(Lib, Version, "ed25519-verify", Sizes.Signed, Managed, () => Verify(edVerify, msg, edSig) ? 1 : 0);
        var own = X25519Keys();
        var peer = X25519Keys();
        b.Measure(Lib, Version, "x25519", 0, Managed, () => Agree(own, peer)[0]);
        var p256 = EcKeys("secp256r1");
        var p256Sign = Ecdsa(p256, true);
        var p256Verify = Ecdsa(p256, false);
        var rs = p256Sign.GenerateSignature(Sha256(msg));
        b.Measure(Lib, Version, "p256-sign", Sizes.Signed, EcdsaNote, () => p256Sign.GenerateSignature(Sha256(msg))[0].IntValue);
        b.Measure(Lib, Version, "p256-verify", Sizes.Signed, EcdsaNote,
            () => p256Verify.VerifySignature(Sha256(msg), rs[0], rs[1]) ? 1 : 0);
        var k1Sign = Ecdsa(EcKeys("secp256k1"), true);
        byte[] digest = Bench.Random(Sizes.Key);
        b.Measure(Lib, Version, "secp256k1-sign", Sizes.Key, EcdsaNote + "; no recovery id",
            () => k1Sign.GenerateSignature(digest)[0].IntValue);
    }
}
