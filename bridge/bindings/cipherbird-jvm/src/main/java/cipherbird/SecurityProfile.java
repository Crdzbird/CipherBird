package cipherbird;

import java.util.List;
import java.util.Locale;

/**
 * A coherent set of algorithm parameters, from ordinary to maximal.
 *
 * <p>Every value moves together, so a maximal KEM is never paired with an
 * interactive-cost KDF by accident. Start a {@link Recipe} from a profile with
 * {@link CipherBird#recipe}, and pass {@link #mlKemLevel()} or
 * {@link #mlDsaLevel()} to the post-quantum methods of {@link CipherBird}.
 * Reach for {@link #MAXIMUM} when the data outlives the threat model you can
 * predict.
 */
public enum SecurityProfile {
    /** Sound modern defaults, fast enough for interactive use. */
    BALANCED,
    /** Stronger parameters and a two-cipher cascade. */
    HIGH,
    /**
     * The strongest option at every choice: category-5 post-quantum parameter
     * sets, a three-layer cascade ending in a key-committing AEAD, and a
     * memory-hard KDF tuned well past interactive comfort.
     */
    MAXIMUM;

    /**
     * The ML-KEM parameter set of this profile.
     *
     * @return ML-KEM-1024 for {@link #MAXIMUM}, ML-KEM-768 otherwise
     */
    public MlKemLevel mlKemLevel() {
        return this == MAXIMUM ? MlKemLevel.ML_KEM_1024 : MlKemLevel.ML_KEM_768;
    }

    /**
     * The ML-DSA parameter set of this profile.
     *
     * @return ML-DSA-87 for {@link #MAXIMUM}, ML-DSA-65 otherwise
     */
    public MlDsaLevel mlDsaLevel() {
        return this == MAXIMUM ? MlDsaLevel.ML_DSA_87 : MlDsaLevel.ML_DSA_65;
    }

    /**
     * The Argon2id passes a {@link Recipe} with a passphrase uses.
     *
     * @return 2, 3 or 4 passes for BALANCED, HIGH or MAXIMUM
     */
    public long argon2Ops() {
        return switch (this) {
            case MAXIMUM -> 4L;
            case HIGH -> 3L;
            case BALANCED -> 2L;
        };
    }

    /**
     * The Argon2id memory a {@link Recipe} with a passphrase uses. Memory is
     * what costs an attacker; raise it as far as the slowest device you must
     * support can bear.
     *
     * @return 64 MiB, 256 MiB or 512 MiB, in bytes, for BALANCED, HIGH or MAXIMUM
     */
    public long argon2Memory() {
        return switch (this) {
            case MAXIMUM -> 512L * 1024 * 1024;
            case HIGH -> 256L * 1024 * 1024;
            case BALANCED -> 64L * 1024 * 1024;
        };
    }

    /**
     * The AEAD cascade of this profile, innermost first. Independent cipher
     * families mean a break of one does not open the envelope, and the
     * key-committing outer layer of {@link #MAXIMUM} closes partitioning-oracle
     * attacks.
     *
     * @return the layers a new {@link Recipe} starts with
     */
    public List<ProtectionLayer> cascade() {
        return switch (this) {
            case MAXIMUM -> List.of(ProtectionLayer.XCHACHA20_POLY1305, ProtectionLayer.AES256_GCM,
                    ProtectionLayer.COMMITTING);
            case HIGH -> List.of(ProtectionLayer.XCHACHA20_POLY1305, ProtectionLayer.AES256_GCM);
            case BALANCED -> List.of(ProtectionLayer.XCHACHA20_POLY1305);
        };
    }

    /**
     * The lower-case name {@link Recipe#describe()} prints.
     *
     * @return "balanced", "high" or "maximum"
     */
    public String label() {
        return name().toLowerCase(Locale.ROOT);
    }
}
