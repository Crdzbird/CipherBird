namespace CipherBirdNet.Demo;

internal static class Passwords
{
    internal static void Run()
    {
        string stored = CipherBird.Argon2idHashStr("correct horse battery staple");
        bool ok = CipherBird.Argon2idVerifyStr("correct horse battery staple", stored);

        byte[] salt = CipherBird.RandomBytes(16);
        byte[] fileKey = CipherBird.Argon2idDerive("correct horse battery staple", salt,
                                                   keyLength: 32, ops: 3, memoryBytes: 256UL * 1024 * 1024);
        Console.WriteLine($"{stored[..30]}... {ok} {fileKey.Length}");
    }
}
