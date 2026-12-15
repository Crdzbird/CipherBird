package cipherbird;

/**
 * The status codes of the engine's C ABI v4: {@code CIPHERBIRD_OK} and the
 * {@code CIPHERBIRD_E_*} codes of cipherbird_c.h. A {@link CipherBirdException}
 * carries one in {@link CipherBirdException#status()}. A newer engine may
 * report a code not listed here; it is still a failure.
 */
public final class CipherBirdStatus {
    private CipherBirdStatus() {}

    /** Success. */
    public static final int OK = 0;
    /** An argument is wrong: a key or nonce of the wrong size, a value out of range, an unknown selector or name. */
    public static final int ARGUMENT = 1;
    /** A check did not hold: a bad signature, MAC or tag, a wrong key or passphrase, a rejected token. */
    public static final int VERIFY = 2;
    /** Input is malformed: bad magic or version, truncated, not canonical. */
    public static final int FORMAT = 3;
    /** The feature is not in this engine's build profile, or the platform lacks it. */
    public static final int UNAVAILABLE = 4;
    /** An allocation failed. */
    public static final int NOMEM = 5;
    /** A caller-provided buffer is too small. */
    public static final int BUFFER = 6;
    /** A handle is in the wrong state, or the engine is not initialized. */
    public static final int STATE = 7;
    /** A file could not be read or written. */
    public static final int IO = 8;
    /** A size, counter or capacity limit was exceeded. */
    public static final int LIMIT = 9;
    /** The operation failed for another reason; the message says which. */
    public static final int FAILED = 10;
    /** An unexpected internal error. */
    public static final int INTERNAL = 11;

    private static final String[] NAMES = {
        "CIPHERBIRD_OK", "CIPHERBIRD_E_ARGUMENT", "CIPHERBIRD_E_VERIFY", "CIPHERBIRD_E_FORMAT",
        "CIPHERBIRD_E_UNAVAILABLE", "CIPHERBIRD_E_NOMEM", "CIPHERBIRD_E_BUFFER", "CIPHERBIRD_E_STATE",
        "CIPHERBIRD_E_IO", "CIPHERBIRD_E_LIMIT", "CIPHERBIRD_E_FAILED", "CIPHERBIRD_E_INTERNAL",
    };

    /**
     * The C constant's name for a status.
     *
     * @param status a status code
     * @return a name such as "CIPHERBIRD_E_VERIFY", or "CIPHERBIRD_E_UNKNOWN" for a code not listed here
     */
    public static String name(int status) {
        return status >= 0 && status < NAMES.length ? NAMES[status] : "CIPHERBIRD_E_UNKNOWN";
    }
}
