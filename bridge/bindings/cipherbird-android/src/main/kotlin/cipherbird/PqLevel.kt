package cipherbird

/** ML-KEM (FIPS 203) parameter sets. */
public enum class MlKemLevel(internal val value: Int) {
    ML_KEM_512(0),
    ML_KEM_768(1),
    ML_KEM_1024(2),
}

/** ML-DSA (FIPS 204) parameter sets. */
public enum class MlDsaLevel(internal val value: Int) {
    ML_DSA_44(0),
    ML_DSA_65(1),
    ML_DSA_87(2),
}
