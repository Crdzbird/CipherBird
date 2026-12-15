namespace CipherBirdNet.Demo;

/// <summary>Every example, in the order the README shows them.</summary>
internal static class Examples
{
    internal static readonly (string Name, Action Run)[] All =
    {
        ("quick start", QuickStart.Run),
        ("hashing and MACs", Hashing.Run),
        ("authenticated encryption", Aead.Run),
        ("passwords", Passwords.Run),
        ("key derivation", KeyDerivation.Run),
        ("signatures", Signatures.Run),
        ("key exchange", KeyExchange.Run),
        ("BLS aggregation", BlsAggregation.Run),
        ("recipes", Recipes.Run),
        ("errors", Errors.Run),
        ("secret handling", Secrets.Run),
    };
}
