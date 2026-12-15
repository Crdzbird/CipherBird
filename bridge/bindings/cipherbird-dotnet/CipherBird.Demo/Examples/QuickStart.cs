using System.Text;
using CipherBirdNet;

namespace CipherBirdNet.Demo;

internal static class QuickStart
{
    internal static void Run()
    {
        CipherBird.Init();

        byte[] digest = CipherBird.Sha256("hello"u8);
        Console.WriteLine(Convert.ToHexString(digest));

        byte[] key = CipherBird.RandomBytes(32);
        byte[] sealedBytes = CipherBird.XChaCha20Encrypt("attack at dawn"u8, key);
        byte[] opened = CipherBird.XChaCha20Decrypt(sealedBytes, key);
        Console.WriteLine(Encoding.UTF8.GetString(opened));

        using KeyPair signer = CipherBird.Ed25519Keygen();
        byte[] signature = CipherBird.Ed25519Sign("release 2.0.0"u8, signer.SecretKey);
        Console.WriteLine(CipherBird.Ed25519Verify("release 2.0.0"u8, signature, signer.PublicKey));
    }
}
