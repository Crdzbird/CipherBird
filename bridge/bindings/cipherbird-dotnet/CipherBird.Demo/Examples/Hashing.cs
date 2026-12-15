namespace CipherBirdNet.Demo;

internal static class Hashing
{
    internal static void Run()
    {
        byte[] data = "some bytes"u8.ToArray();
        byte[] sha256 = CipherBird.Sha256(data);
        byte[] sha512 = CipherBird.Sha512(data);
        byte[] blake2b = CipherBird.Blake2b(data);
        byte[] blake3 = CipherBird.Blake3(data, outputLength: 64);

        byte[] macKey = CipherBird.RandomBytes(32);
        byte[] mac = CipherBird.HmacSha256(data, macKey);
        bool authentic = CipherBird.HmacSha256Verify(data, mac, macKey);
        bool sameTag = CipherBird.SecureEqual(mac, CipherBird.HmacSha256(data, macKey));
        Console.WriteLine($"{sha256.Length} {sha512.Length} {blake2b.Length} {blake3.Length} {authentic} {sameTag}");
    }
}
