package cipherbird;

/**
 * Marks the library's own recipe parts. It is package-private, so a custom
 * {@link ProtectionLayer}, {@link KeySource} or {@link SignatureScheme} can
 * never claim a reserved id by pretending to be built in.
 */
interface Builtin {
    /** Refuses a custom part whose id is outside 128 to 255, the range left to custom parts; built-in parts pass. */
    static void requireValidId(Object part, int id, String what) {
        if (part instanceof Builtin) return;
        if (id < 128 || id > 255) {
            throw new IllegalArgumentException("cipherbird: custom " + what
                    + " ids must be in 128..255 (0-127 are reserved), got " + id);
        }
    }
}
