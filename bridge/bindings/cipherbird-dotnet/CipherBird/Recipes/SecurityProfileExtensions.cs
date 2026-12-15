namespace CipherBirdNet;

/// <summary>The parameters each <see cref="SecurityProfile"/> stands for.</summary>
public static class SecurityProfileExtensions
{
    /// <summary>The ML-KEM parameter set of the profile.</summary>
    /// <param name="profile">The profile.</param>
    /// <returns><see cref="CipherBirdNet.MlKemLevel.Level1024"/> for Maximum, <see cref="CipherBirdNet.MlKemLevel.Level768"/> otherwise.</returns>
    public static MlKemLevel MlKemLevel(this SecurityProfile profile)
        => profile == SecurityProfile.Maximum ? CipherBirdNet.MlKemLevel.Level1024 : CipherBirdNet.MlKemLevel.Level768;

    /// <summary>The ML-DSA parameter set of the profile.</summary>
    /// <param name="profile">The profile.</param>
    /// <returns><see cref="CipherBirdNet.MlDsaLevel.Level87"/> for Maximum, <see cref="CipherBirdNet.MlDsaLevel.Level65"/> otherwise.</returns>
    public static MlDsaLevel MlDsaLevel(this SecurityProfile profile)
        => profile == SecurityProfile.Maximum ? CipherBirdNet.MlDsaLevel.Level87 : CipherBirdNet.MlDsaLevel.Level65;

    /// <summary>The Argon2id pass count a <see cref="Recipe"/> uses for a passphrase.</summary>
    /// <param name="profile">The profile.</param>
    /// <returns>4 for Maximum, 3 for High, 2 for Balanced.</returns>
    public static ulong Argon2Ops(this SecurityProfile profile) => profile switch
    {
        SecurityProfile.Maximum => 4UL,
        SecurityProfile.High => 3UL,
        _ => 2UL,
    };

    /// <summary>
    /// The Argon2id memory cost in bytes a <see cref="Recipe"/> uses for a
    /// passphrase. Memory is what costs an attacker most; raise it as far as
    /// the slowest device that must open the envelope can bear.
    /// </summary>
    /// <param name="profile">The profile.</param>
    /// <returns>512 MiB for Maximum, 256 MiB for High, 64 MiB for Balanced.</returns>
    public static ulong Argon2Memory(this SecurityProfile profile) => profile switch
    {
        SecurityProfile.Maximum => 512UL * 1024 * 1024,
        SecurityProfile.High => 256UL * 1024 * 1024,
        _ => 64UL * 1024 * 1024,
    };

    /// <summary>The authenticated-encryption layers of the profile, innermost first.</summary>
    /// <param name="profile">The profile.</param>
    /// <returns>A new array of the layers.</returns>
    public static ProtectionLayer[] Cascade(this SecurityProfile profile) => profile switch
    {
        SecurityProfile.Maximum => new[]
        {
            ProtectionLayer.XChaCha20Poly1305, ProtectionLayer.Aes256Gcm, ProtectionLayer.Committing,
        },
        SecurityProfile.High => new[] { ProtectionLayer.XChaCha20Poly1305, ProtectionLayer.Aes256Gcm },
        _ => new[] { ProtectionLayer.XChaCha20Poly1305 },
    };
}
