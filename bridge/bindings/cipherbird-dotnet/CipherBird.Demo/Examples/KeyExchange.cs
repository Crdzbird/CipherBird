namespace CipherBirdNet.Demo;

internal static class KeyExchange
{
    internal static void Run()
    {
        using KeyPair alice = CipherBird.X25519Keygen();
        using KeyPair bob = CipherBird.X25519Keygen();
        byte[] aliceSecret = CipherBird.X25519SharedSecret(alice.SecretKey, bob.PublicKey);
        byte[] bobSecret = CipherBird.X25519SharedSecret(bob.SecretKey, alice.PublicKey);
        byte[] sessionKey = CipherBird.HkdfDerive(aliceSecret, info: "chat v1"u8);

        using KeyPair recipient = CipherBird.MlKemKeygen(MlKemLevel.Level768);
        using Encapsulation sent = CipherBird.MlKemEncapsulate(recipient.PublicKey);
        byte[] received = CipherBird.MlKemDecapsulate(sent.Ciphertext, recipient.SecretKey);

        using KeyPair hybrid = CipherBird.HybridKemKeygen();
        var (ciphertext, senderKey) = CipherBird.HybridKemEncapsulate(hybrid.PublicKey);
        byte[] recipientKey = CipherBird.HybridKemDecapsulate(ciphertext, hybrid.SecretKey);
        byte[] box = CipherBird.XChaCha20Encrypt("post-quantum hello"u8, senderKey);
        Console.WriteLine($"{aliceSecret.AsSpan().SequenceEqual(bobSecret)} {sessionKey.Length} "
                          + $"{received.AsSpan().SequenceEqual(sent.SharedSecret)} "
                          + $"{CipherBird.XChaCha20Decrypt(box, recipientKey).Length}");
    }
}
