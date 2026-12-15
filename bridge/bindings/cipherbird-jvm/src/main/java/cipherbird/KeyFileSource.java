package cipherbird;

/**
 * The key derived from a media file, the same on every machine. Uses the
 * reproducible entropy path; the random one could never reopen its own envelope.
 */
final class KeyFileSource implements KeySource, Builtin {
    private final String path;

    KeyFileSource(String path) {
        this.path = path;
    }

    @Override
    public int id() {
        return 2;
    }

    @Override
    public String label() {
        return "keyFile";
    }

    @Override
    public byte[] deriveRoot(CipherBird lib, byte[] salt, long ops, long memory) {
        return lib.keyFromFileDeterministic(path);
    }
}
