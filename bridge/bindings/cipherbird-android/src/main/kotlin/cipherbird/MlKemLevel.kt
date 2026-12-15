package cipherbird

/** The ML-KEM (FIPS 203) parameter sets. */
public enum class MlKemLevel(internal val value: Int) {
    /** ML-KEM-512, NIST security category 1. */
    ML_KEM_512(0),

    /** ML-KEM-768, NIST security category 3; the default. */
    ML_KEM_768(1),

    /** ML-KEM-1024, NIST security category 5. */
    ML_KEM_1024(2),
}
