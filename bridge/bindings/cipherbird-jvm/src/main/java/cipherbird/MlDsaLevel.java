package cipherbird;

/** The ML-DSA (FIPS 204) parameter sets; the C ABI's {@code CIPHERBIRD_ML_DSA_*} values. */
public enum MlDsaLevel {
    /** ML-DSA-44, NIST security category 2. */
    ML_DSA_44(0),
    /** ML-DSA-65, NIST security category 3; the default. */
    ML_DSA_65(1),
    /** ML-DSA-87, NIST security category 5. */
    ML_DSA_87(2);

    private final int value;

    MlDsaLevel(int value) {
        this.value = value;
    }

    /** The level argument the C ABI takes. */
    int value() {
        return value;
    }
}
