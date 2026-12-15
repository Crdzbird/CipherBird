package cipherbird;

/** A 32-byte full-entropy key used as it is. */
final class RawKeySource implements KeySource, Builtin {
    private final byte[] key;

    RawKeySource(byte[] key) {
        if (key.length != 32) {
            throw new IllegalArgumentException("cipherbird: root key must be exactly 32 bytes, got " + key.length);
        }
        this.key = key.clone();
    }

    @Override
    public int id() {
        return 0;
    }

    @Override
    public String label() {
        return "raw";
    }

    @Override
    public byte[] deriveRoot(CipherBird lib, byte[] salt, long ops, long memory) {
        return key;
    }
}
