namespace CipherBirdNet.Demo;

internal static class Recipes
{
    internal static void Run()
    {
        byte[] key = CipherBird.RandomBytes(32);
        byte[] envelope = CipherBird.NewRecipe(SecurityProfile.High).WithKey(key).Seal("ledger"u8);
        byte[] ledger = CipherBird.NewRecipe(SecurityProfile.High).WithKey(key).Open(envelope);

        var byPassphrase = CipherBird.NewRecipe().WithPassphrase("correct horse battery staple");
        byte[] locked = byPassphrase.Seal("diary"u8);

        using KeyPair author = CipherBird.Ed25519Keygen();
        byte[] signedEnvelope = CipherBird.MaximumSecurity().WithKey(key).SignedBy(author.SecretKey).Seal("contract"u8);
        byte[] contract = CipherBird.MaximumSecurity().WithKey(key).VerifiedBy(author.PublicKey).Open(signedEnvelope);

        Console.WriteLine(byPassphrase.Describe());
        Console.WriteLine($"{ledger.Length} {byPassphrase.Open(locked).Length} {contract.Length}");
    }
}
