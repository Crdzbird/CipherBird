namespace CipherBirdNet.Tests;

public sealed class RecipeTests : EngineTest
{
    private static readonly byte[] Secret = "the treaty text nobody may read"u8.ToArray();
    private readonly byte[] _key = CipherBird.RandomBytes(32);

    private static Recipe Cheap(Recipe r) => r.Argon2Cost(1, 8UL * 1024 * 1024);

    private static void RoundTrips(Recipe seal, Recipe open) => Assert.Equal(Secret, open.Open(seal.Seal(Secret)));

    [Fact]
    public void ProfilesAreOrdered()
    {
        const SecurityProfile Max = SecurityProfile.Maximum;
        Assert.Equal(MlKemLevel.Level1024, Max.MlKemLevel());
        Assert.Equal(MlDsaLevel.Level87, Max.MlDsaLevel());
        Assert.Equal(MlKemLevel.Level768, SecurityProfile.Balanced.MlKemLevel());
        Assert.Equal(MlDsaLevel.Level65, SecurityProfile.High.MlDsaLevel());
        Assert.Equal(new[] { 1, 2, 3 }, Max.Cascade().Select(l => l.Id));
        Assert.Equal(new[] { 1, 2 }, SecurityProfile.High.Cascade().Select(l => l.Id));
        Assert.True(SecurityProfile.Balanced.Argon2Memory() < SecurityProfile.High.Argon2Memory());
        Assert.True(SecurityProfile.High.Argon2Ops() < Max.Argon2Ops());
    }

    [Theory]
    [InlineData(SecurityProfile.Balanced)]
    [InlineData(SecurityProfile.High)]
    [InlineData(SecurityProfile.Maximum)]
    public void RawKeyRoundTripsAtEveryProfile(SecurityProfile profile)
    {
        var r = CipherBird.NewRecipe(profile).WithKey(_key);
        RoundTrips(r, r);
    }

    [Fact]
    public void PassphraseRoundTripsAndRecordsItsCost()
    {
        var sealing = Cheap(CipherBird.MaximumSecurity().WithPassphrase("correct horse battery staple"));
        var envelope = sealing.Seal(Secret);
        Assert.Equal(Secret, CipherBird.MaximumSecurity().WithPassphrase("correct horse battery staple").Open(envelope));
        Assert.Equal(CipherBirdStatus.Verify, Fails(() => CipherBird.MaximumSecurity().WithPassphrase("wrong").Open(envelope)).Status);
    }

    [Fact]
    public void KeyFileRoundTrips()
    {
        using var dir = new TempDirectory();
        var keyFile = dir.File("key.ppm");
        File.WriteAllBytes(keyFile, NoisePpm(96, 96, 0x5EED));
        RoundTrips(CipherBird.NewRecipe().WithKeyFile(keyFile), CipherBird.NewRecipe().WithKeyFile(keyFile));
    }

    [Fact]
    public void LayersCanBeChosen()
    {
        RoundTrips(CipherBird.NewRecipe().WithKey(_key).WithLayers(new[] { ProtectionLayer.Molecular }), CipherBird.NewRecipe().WithKey(_key));
        var one = CipherBird.NewRecipe().WithKey(_key).WithLayers(new[] { ProtectionLayer.XChaCha20Poly1305 }).Seal(Secret);
        var three = CipherBird.NewRecipe().WithKey(_key)
            .WithLayers(new[] { ProtectionLayer.XChaCha20Poly1305, ProtectionLayer.Aes256Gcm })
            .AddLayer(ProtectionLayer.Committing).Seal(Secret);
        Assert.True(three.Length > one.Length);
        Assert.Equal(Secret, CipherBird.NewRecipe().WithKey(_key).Open(three));
        Assert.Throws<ArgumentException>(() => CipherBird.NewRecipe().WithLayers(Array.Empty<ProtectionLayer>()));
    }

    [Fact]
    public void SignedEnvelopesVerify()
    {
        var (publicKey, secretKey) = CipherBird.Ed25519Keygen();
        var signed = CipherBird.NewRecipe(SecurityProfile.High).WithKey(_key).SignedBy(secretKey).VerifiedBy(publicKey);
        var envelope = signed.Seal(Secret);
        Assert.Equal(Secret, signed.Open(envelope));
        var (impostor, _) = CipherBird.Ed25519Keygen();
        Assert.Equal(CipherBirdStatus.Verify, Fails(() => CipherBird.NewRecipe(SecurityProfile.High).WithKey(_key).VerifiedBy(impostor).Open(envelope)).Status);
        Assert.Equal(CipherBirdStatus.Failed, Fails(() => CipherBird.NewRecipe(SecurityProfile.High).WithKey(_key).Open(envelope)).Status);
        Assert.Throws<ArgumentException>(() => CipherBird.NewRecipe().SignedBy(secretKey, SignatureAlgorithm.None));
    }

    [Fact]
    public void HybridSignedEnvelopesVerify()
    {
        var (publicKey, secretKey) = CipherBird.HybridSigKeygen();
        var r = CipherBird.NewRecipe().WithKey(_key).SignedBy(secretKey, SignatureAlgorithm.Hybrid).VerifiedBy(publicKey);
        RoundTrips(r, r);
    }

    [Fact]
    public void FecRepairsAFlippedBit()
    {
        var r = CipherBird.NewRecipe().WithKey(_key).WithFec(FecScheme.Repetition3);
        var envelope = r.Seal(Secret);
        envelope[envelope.Length / 2] ^= 1;
        Assert.Equal(Secret, r.Open(envelope));
    }

    [Fact]
    public void HidesInACarrier()
    {
        using var dir = new TempDirectory();
        var cover = dir.File("cover.ppm");
        var carrier = dir.File("carrier.ppm");
        File.WriteAllBytes(cover, NoisePpm(256, 256, 0x0FF1CE));
        var r = Cheap(CipherBird.MaximumSecurity().WithPassphrase("a long passphrase here"));
        r.SealIntoCarrier(Secret, cover, carrier);
        Assert.Equal(Secret, r.OpenFromCarrier(carrier));
    }

    [Fact]
    public void FailsClosed()
    {
        var r = CipherBird.NewRecipe(SecurityProfile.High).WithKey(_key);
        var tampered = r.Seal(Secret);
        tampered[^1] ^= 1;
        Assert.Equal(CipherBirdStatus.Verify, Fails(() => r.Open(tampered)).Status);
        var header = r.Seal(Secret);
        header[10] ^= 0xFF;
        Assert.Equal(CipherBirdStatus.Verify, Fails(() => r.Open(header)).Status);
        Assert.Equal(CipherBirdStatus.Verify, Fails(() => CipherBird.NewRecipe().WithKey(CipherBird.RandomBytes(32)).Open(r.Seal(Secret))).Status);
        Assert.Equal(CipherBirdStatus.Format, Fails(() => r.Open(new byte[64])).Status);
        Assert.Equal(CipherBirdStatus.Format, Fails(() => r.Open("not an envelope at all"u8)).Status);
        Assert.Throws<ArgumentException>(() => CipherBird.NewRecipe().WithKey(new byte[31]));
        Assert.Equal(CipherBirdStatus.Failed, Fails(() => CipherBird.NewRecipe().Seal(Secret)).Status);
    }

    [Fact]
    public void CustomLayersRoundTripThroughTheRegistry()
    {
        ProtectionLayer.Register(new MyLayer());
        ProtectionLayer.Register(new BeltAndBraces());
        RoundTrips(CipherBird.NewRecipe().WithKey(_key).WithLayers(new[] { new MyLayer() }), CipherBird.NewRecipe().WithKey(_key));
        var belt = CipherBird.NewRecipe().WithKey(_key).WithLayers(new[] { new BeltAndBraces() });
        var envelope = belt.Seal(Secret);
        Assert.Equal(Secret, CipherBird.NewRecipe().WithKey(_key).Open(envelope));
        envelope[^1] ^= 1;
        Assert.Throws<CipherBirdException>(() => belt.Open(envelope));
        var nested = new CascadeLayer(202, "nested", new ProtectionLayer[] { new BeltAndBraces(), ProtectionLayer.Committing });
        ProtectionLayer.Register(nested);
        RoundTrips(CipherBird.NewRecipe().WithKey(_key).WithLayers(new[] { ProtectionLayer.XChaCha20Poly1305, nested }),
                   CipherBird.NewRecipe().WithKey(_key));
    }

    [Fact]
    public void ReservedIdsAreRefused()
    {
        Assert.Throws<ArgumentException>(() => ProtectionLayer.Register(new Impostor()));
        Assert.Throws<ArgumentException>(() => CipherBird.NewRecipe().AddLayer(new Impostor()));
        Assert.Throws<ArgumentException>(() => CipherBird.NewRecipe().SignedWith(new FakeEd25519()));
        ProtectionLayer.Register(new MyLayer());
        Assert.Throws<InvalidOperationException>(
            () => ProtectionLayer.Register(new CascadeLayer(200, "other", new[] { ProtectionLayer.XChaCha20Poly1305 })));
        Assert.Throws<ArgumentException>(() => new CascadeLayer(230, "empty", Array.Empty<ProtectionLayer>()));
        Assert.Equal("committing", ProtectionLayer.Committing.ToString());
    }

    [Fact]
    public void UnregisteredLayerIdIsReported()
    {
        var envelope = CipherBird.NewRecipe().WithKey(_key)
            .WithLayers(new[] { new CascadeLayer(240, "never-registered", new[] { ProtectionLayer.XChaCha20Poly1305 }) }).Seal(Secret);
        Assert.Equal(CipherBirdStatus.Failed, Fails(() => CipherBird.NewRecipe().WithKey(_key).Open(envelope)).Status);
    }

    [Fact]
    public void WireNameFeedsTheKeyDerivation()
    {
        var a = CipherBird.NewRecipe().WithKey(_key).WithLayers(new[] { new MyLayer() }).Seal(Secret);
        var b = CipherBird.NewRecipe().WithKey(_key)
            .WithLayers(new[] { new CascadeLayer(203, "renamed", new[] { ProtectionLayer.XChaCha20Poly1305 }) }).Seal(Secret);
        Assert.Equal(a.Length, b.Length);
        Assert.NotEqual(a, b);
    }

    [Fact]
    public void CustomKeySourcesAndSchemesWork()
    {
        var token = CipherBird.RandomBytes(32);
        var envelope = CipherBird.NewRecipe().WithKeySource(new TokenSource(token)).Seal(Secret);
        Assert.Equal(Secret, CipherBird.NewRecipe().WithKeySource(new TokenSource(token)).Open(envelope));
        Assert.Throws<CipherBirdException>(() => CipherBird.NewRecipe().WithKeySource(new TokenSource(CipherBird.RandomBytes(32))).Open(envelope));
        Assert.Equal(CipherBirdStatus.Argument, Fails(() => CipherBird.NewRecipe().WithKey(_key).Open(envelope)).Status);
        Assert.Throws<CipherBirdException>(() => CipherBird.NewRecipe().WithKeySource(new WeakSource()).Seal(Secret));

        var (publicKey, secretKey) = CipherBird.Ed25519Keygen();
        var signed = CipherBird.NewRecipe().WithKey(_key).SignedWith(new PrefixedEd25519(secretKey: secretKey)).Seal(Secret);
        Assert.Equal(Secret, CipherBird.NewRecipe().WithKey(_key).VerifiedWith(new PrefixedEd25519(publicKey: publicKey)).Open(signed));
        Assert.Throws<CipherBirdException>(() => CipherBird.NewRecipe().WithKey(_key).VerifiedBy(publicKey).Open(signed));
        Assert.Throws<CipherBirdException>(() => CipherBird.NewRecipe().WithKey(_key).Open(signed));
        Assert.Throws<CipherBirdException>(
            () => CipherBird.NewRecipe().WithKey(_key).VerifiedWith(new Ed25519Signature(publicKey: publicKey)).Open(signed));
        Assert.Throws<CipherBirdException>(() => new Ed25519Signature(publicKey: publicKey).Sign(Secret));
        Assert.Throws<CipherBirdException>(() => new HybridSignature().Sign(Secret));
        Assert.False(new HybridSignature().Verify(Secret, new byte[10]));
    }

    [Fact]
    public void DescribeNamesTheParts()
    {
        var d = CipherBird.NewRecipe().WithKeySource(new TokenSource(_key)).WithLayers(new[] { new BeltAndBraces() }).Describe();
        Assert.Contains("token", d);
        Assert.Contains("belt-and-braces", d);
        var p = Cheap(CipherBird.NewRecipe(SecurityProfile.High).WithPassphrase("pw")).Describe();
        Assert.Contains("Recipe(high)", p);
        Assert.Contains("argon2id : ops=1, mem=8MiB", p);
        Assert.Equal(1, new PassphraseKeySource("x").Id);
        Assert.Equal(0, new RawKeySource(_key).Id);
        Assert.Equal(2, new KeyFileSource("k").Id);
    }
}
