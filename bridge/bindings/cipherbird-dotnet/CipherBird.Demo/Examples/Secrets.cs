namespace CipherBirdNet.Demo;

internal static class Secrets
{
    internal static void Run()
    {
        using SecretBytes key = SecretBytes.Take(CipherBird.RandomBytes(32));
        byte[] box = CipherBird.XChaCha20Encrypt("short-lived"u8, key.AsSpan());

        using (KeyPair pair = CipherBird.X25519Keygen())
        {
            Console.WriteLine($"{box.Length} {pair.SecretKey.Length}");
        }
    }
}
