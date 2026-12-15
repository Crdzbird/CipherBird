using System.Text.RegularExpressions;

namespace CipherBirdNet.Tests;

public sealed class EngineInfoTests : EngineTest
{
    [Fact]
    public void InitIsIdempotent()
    {
        CipherBird.Init();
        CipherBird.Init();
    }

    [Fact]
    public void VersionIsSemantic() => Assert.Matches(new Regex(@"^\d+\.\d+\.\d+$"), CipherBird.Version());

    [Fact]
    public void AbiMajorIsFour()
    {
        Assert.Equal(4, CipherBird.AbiMajor);
        Assert.Equal((uint)CipherBird.AbiMajor, CipherBird.AbiVersion() >> 16);
    }

    [Fact]
    public void AttestedEngineHasTheWrappedFamilies()
    {
        var wrapped = EngineFeature.Classic | EngineFeature.Blake3 | EngineFeature.PostQuantum | EngineFeature.OpenSsl
                      | EngineFeature.Hybrid | EngineFeature.Bls | EngineFeature.P256 | EngineFeature.Stego
                      | EngineFeature.MediaEntropy;
        Assert.True(CipherBird.Has(wrapped));
        Assert.Equal(wrapped, CipherBird.Features() & wrapped);
    }

    [Fact]
    public void ShippedEngineHasNoTestHooks() => Assert.False(CipherBird.Has(EngineFeature.TestHooks));

    [Fact]
    public void HasNoneIsTrivially() => Assert.True(CipherBird.Has(EngineFeature.None));
}
