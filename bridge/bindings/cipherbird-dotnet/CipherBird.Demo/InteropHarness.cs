namespace CipherBirdNet.Demo;

/// <summary>
/// The .NET end of scripts/verify_recipe_interop.sh: "seal DIR" writes one
/// envelope per configuration, "open DIR" opens the ones another binding wrote.
/// The inputs are fixed so every language derives the same keys.
/// </summary>
internal static class InteropHarness
{
    private const string KeyHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    private const string SeedHex = "d463cb8e5a1b8f2e6c4a90f37d215e08b9c6a4713f2085dcae6b19347c50f2a6";
    private const string Passphrase = "interop passphrase";
    private static readonly byte[] Plaintext = "cross-language recipe envelope"u8.ToArray();

    internal static int Run(string mode, string directory)
    {
        using var signer = CipherBird.Ed25519KeygenFromSeed(Convert.FromHexString(SeedHex));
        var configs = Configs(signer);
        var failures = 0;
        foreach (var (name, recipe) in configs)
        {
            var path = Path.Combine(directory, $"{name}.bin");
            if (mode == "seal")
            {
                File.WriteAllBytes(path, recipe.Seal(Plaintext));
                continue;
            }
            failures += Opens(name, recipe, path) ? 0 : 1;
        }
        if (mode == "seal") Console.WriteLine($"  dotnet sealed {configs.Count} envelopes");
        return failures == 0 ? 0 : 1;
    }

    private static bool Opens(string name, Recipe recipe, string path)
    {
        try
        {
            var ok = recipe.Open(File.ReadAllBytes(path)).AsSpan().SequenceEqual(Plaintext);
            Console.WriteLine($"{(ok ? "  ok  " : " FAIL ")} dotnet opens {name}");
            return ok;
        }
        catch (Exception e) when (e is CipherBirdException or IOException)
        {
            Console.WriteLine($" FAIL  dotnet opens {name}: {e.Message}");
            return false;
        }
    }

    private static List<(string Name, Recipe Recipe)> Configs(KeyPair signer)
    {
        var key = Convert.FromHexString(KeyHex);
        return new List<(string, Recipe)>
        {
            ("balanced", CipherBird.NewRecipe().WithKey(key)),
            ("maximum", CipherBird.NewRecipe(SecurityProfile.Maximum).WithKey(key)),
            ("signed", CipherBird.NewRecipe(SecurityProfile.High).WithKey(key)
                .SignedBy(signer.SecretKey, SignatureAlgorithm.Ed25519).VerifiedBy(signer.PublicKey)),
            ("passphrase", CipherBird.NewRecipe().WithPassphrase(Passphrase).Argon2Cost(1, 8UL * 1024 * 1024)),
            ("fec", CipherBird.NewRecipe().WithKey(key).WithFec(FecScheme.Repetition3)),
        };
    }
}
