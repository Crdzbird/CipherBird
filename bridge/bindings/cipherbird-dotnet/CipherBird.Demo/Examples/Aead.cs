namespace CipherBirdNet.Demo;

internal static class Aead
{
    internal static void Run()
    {
        byte[] key = CipherBird.RandomBytes(32);
        byte[] header = "invoice 42"u8.ToArray();

        byte[] box = CipherBird.XChaCha20Encrypt("amount: 100"u8, key, aad: header);
        byte[] plain = CipherBird.XChaCha20Decrypt(box, key, aad: header);

        if (CipherBird.Aes256GcmAvailable())
        {
            byte[] gcm = CipherBird.Aes256GcmEncrypt(plain, key, header);
            plain = CipherBird.Aes256GcmDecrypt(gcm, key, header);
        }

        byte[] committed = CipherBird.CommittingEncrypt(plain, key, header);
        Console.WriteLine(CipherBird.CommittingDecrypt(committed, key, header).Length);
    }
}
