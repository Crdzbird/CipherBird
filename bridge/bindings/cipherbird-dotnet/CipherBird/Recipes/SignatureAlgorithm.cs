namespace CipherBirdNet;

/// <summary>The built-in signature schemes, for the <see cref="Recipe.SignedBy"/> shorthand.</summary>
public enum SignatureAlgorithm
{
    /// <summary>No signature. The AEAD still guarantees integrity, but not who sealed it.</summary>
    None = 0,
    /// <summary>Ed25519.</summary>
    Ed25519 = 1,
    /// <summary>Ed25519 + ML-DSA-65; a forgery needs breaking both.</summary>
    Hybrid = 2,
}
