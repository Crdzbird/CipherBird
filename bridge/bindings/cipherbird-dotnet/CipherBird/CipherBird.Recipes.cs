namespace CipherBirdNet;

public static partial class CipherBird
{
    /// <summary>Starts a <see cref="Recipe"/> with the layers and costs of <paramref name="profile"/>.</summary>
    /// <param name="profile">How strong the defaults are; Balanced unless given.</param>
    /// <returns>A recipe that still needs a key.</returns>
    public static Recipe NewRecipe(SecurityProfile profile = SecurityProfile.Balanced) => new(profile);

    /// <summary>Starts a <see cref="Recipe"/> with the strongest option at every choice (<see cref="SecurityProfile.Maximum"/>).</summary>
    /// <returns>A recipe that still needs a key.</returns>
    public static Recipe MaximumSecurity() => new(SecurityProfile.Maximum);
}
