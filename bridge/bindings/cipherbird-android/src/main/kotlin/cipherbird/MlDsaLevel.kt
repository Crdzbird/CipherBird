package cipherbird

/** The ML-DSA (FIPS 204) parameter sets. */
public enum class MlDsaLevel(internal val value: Int) {
    /** ML-DSA-44, NIST security category 2. */
    ML_DSA_44(0),

    /** ML-DSA-65, NIST security category 3; the default. */
    ML_DSA_65(1),

    /** ML-DSA-87, NIST security category 5. */
    ML_DSA_87(2),
}
