namespace CipherBirdNet.Demo;

internal static class Errors
{
    internal static void Run()
    {
        byte[] key = CipherBird.RandomBytes(32);
        byte[] box = CipherBird.XChaCha20Encrypt("hi"u8, key);
        box[^1] ^= 1;
        try
        {
            CipherBird.XChaCha20Decrypt(box, key);
        }
        catch (CipherBirdException e) when (e.Status == CipherBirdStatus.Verify)
        {
            Console.WriteLine($"rejected: {e.StatusName}");
        }

        try
        {
            CipherBird.XChaCha20Encrypt("hi"u8, new byte[16]);
        }
        catch (CipherBirdException e) when (e.Status == CipherBirdStatus.Argument)
        {
            Console.WriteLine($"bad key: {e.Message}");
        }
    }
}
