namespace CipherBirdNet;

/// <summary>
/// ML-DSA parameter sets (FIPS 204). The values are the CIPHERBIRD_ML_DSA_*
/// constants of the C ABI. <see cref="Level65"/> is the recommended default.
/// </summary>
public enum MlDsaLevel
{
    /// <summary>ML-DSA-44, NIST security category 2. Signature 2420 bytes.</summary>
    Level44 = 0,
    /// <summary>ML-DSA-65, NIST category 3, the default. Signature 3309 bytes.</summary>
    Level65 = 1,
    /// <summary>ML-DSA-87, NIST category 5. Signature 4627 bytes.</summary>
    Level87 = 2,
}
