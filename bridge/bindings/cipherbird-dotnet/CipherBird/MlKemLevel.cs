namespace CipherBirdNet;

/// <summary>
/// ML-KEM parameter sets (FIPS 203). The values are the CIPHERBIRD_ML_KEM_*
/// constants of the C ABI. <see cref="Level768"/> is the recommended default.
/// </summary>
public enum MlKemLevel
{
    /// <summary>ML-KEM-512, NIST security category 1. Public key 800 bytes, ciphertext 768 bytes.</summary>
    Level512 = 0,
    /// <summary>ML-KEM-768, NIST category 3, the default. Public key 1184 bytes, ciphertext 1088 bytes.</summary>
    Level768 = 1,
    /// <summary>ML-KEM-1024, NIST category 5. Public key 1568 bytes, ciphertext 1568 bytes.</summary>
    Level1024 = 2,
}
