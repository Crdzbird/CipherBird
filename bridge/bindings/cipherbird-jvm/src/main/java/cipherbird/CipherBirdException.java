package cipherbird;

/**
 * An error reported by the native engine or by recipe validation.
 * {@link #status()} says what kind of failure it is, one of the
 * {@link CipherBirdStatus} codes, so callers can branch on it (for example
 * {@link CipherBirdStatus#VERIFY} for a tampered ciphertext against
 * {@link CipherBirdStatus#ARGUMENT} for a key of the wrong size) instead of
 * parsing the message.
 */
public final class CipherBirdException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    private final int status;

    /** A failure with the given status and message. */
    public CipherBirdException(int status, String message) {
        super(describe(status, message));
        this.status = status;
    }

    /** The engine status of the failure, one of the {@link CipherBirdStatus} codes. */
    public int status() { return status; }

    /** The status as the C constant's name, such as "CIPHERBIRD_E_VERIFY". */
    public String statusName() { return CipherBirdStatus.name(status); }

    /** The message in plain ASCII, or the status name when the engine gave none. */
    private static String describe(int status, String message) {
        if (message == null || message.isEmpty()) return "cipherbird: " + CipherBirdStatus.name(status);
        char[] chars = message.toCharArray();
        for (int i = 0; i < chars.length; i++) {
            if (chars[i] < 0x20 || chars[i] > 0x7e) chars[i] = '?';
        }
        return new String(chars);
    }
}
