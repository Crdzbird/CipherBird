namespace CipherBirdNet.Demo;

internal static class Signatures
{
    internal static void Run()
    {
        byte[] message = "transfer 100 to alice"u8.ToArray();

        using KeyPair ed = CipherBird.Ed25519Keygen();
        bool edOk = CipherBird.Ed25519Verify(message, CipherBird.Ed25519Sign(message, ed.SecretKey), ed.PublicKey);

        using KeyPair es256 = CipherBird.P256GenerateKey();
        byte[] jwsSignature = CipherBird.P256Sign(es256.SecretKey, message);
        bool p256Ok = CipherBird.P256Verify(es256.PublicKey, message, jwsSignature);

        using KeyPair pq = CipherBird.MlDsaKeygen(MlDsaLevel.Level65);
        bool pqOk = CipherBird.MlDsaVerify(message, CipherBird.MlDsaSign(message, pq.SecretKey), pq.PublicKey);

        using KeyPair hybrid = CipherBird.HybridSigKeygen();
        bool hybridOk = CipherBird.HybridSigVerify(message, CipherBird.HybridSigSign(message, hybrid.SecretKey), hybrid.PublicKey);
        Console.WriteLine($"{edOk} {p256Ok} {pqOk} {hybridOk}");
    }
}
