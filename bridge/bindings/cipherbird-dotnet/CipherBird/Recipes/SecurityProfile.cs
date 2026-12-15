namespace CipherBirdNet;

/// <summary>
/// A coherent set of <see cref="Recipe"/> parameters, from ordinary to
/// maximal. Every parameter moves together, so a strong cipher cascade is
/// never paired with a weak passphrase cost by accident.
/// </summary>
public enum SecurityProfile
{
    /// <summary>Sound modern defaults, fast enough for interactive use: one XChaCha20-Poly1305 layer, Argon2id at 64 MiB.</summary>
    Balanced,
    /// <summary>A two-cipher cascade (XChaCha20-Poly1305, then AES-256-GCM) and Argon2id at 256 MiB.</summary>
    High,
    /// <summary>
    /// The strongest option at every choice: a three-layer cascade ending in
    /// a key-committing AEAD, Argon2id at 512 MiB, and the category-5
    /// post-quantum parameter sets.
    /// </summary>
    Maximum,
}
