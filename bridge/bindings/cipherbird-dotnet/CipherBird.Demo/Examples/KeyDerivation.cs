namespace CipherBirdNet.Demo;

internal static class KeyDerivation
{
    internal static void Run()
    {
        byte[] sharedSecret = CipherBird.RandomBytes(32);
        byte[] salt = CipherBird.RandomBytes(32);
        byte[] encryptionKey = CipherBird.HkdfDerive(sharedSecret, salt, "myapp v1 encryption"u8, 32);
        byte[] macKey = CipherBird.HkdfDerive(sharedSecret, salt, "myapp v1 mac"u8, 32);
        byte[] subkey = CipherBird.Blake3DeriveKey("myapp 2026-12 session key", sharedSecret);
        Console.WriteLine($"{encryptionKey.Length} {macKey.Length} {subkey.Length}");
    }
}
