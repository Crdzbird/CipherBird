package cipherbird;

/** One of the library's own {@link ProtectionLayer}s: one AEAD of {@link CipherBird} under a reserved id. */
final class BuiltinLayer implements ProtectionLayer, Builtin {
    /** An AEAD method of {@link CipherBird}: (data, key, aad) to sealed or opened data. */
    @FunctionalInterface
    interface Aead {
        byte[] apply(CipherBird lib, byte[] data, byte[] key, byte[] aad);
    }

    private final int id;
    private final String wireName;
    private final Aead seal;
    private final Aead open;

    BuiltinLayer(int id, String wireName, Aead seal, Aead open) {
        this.id = id;
        this.wireName = wireName;
        this.seal = seal;
        this.open = open;
    }

    @Override
    public int id() {
        return id;
    }

    @Override
    public String wireName() {
        return wireName;
    }

    @Override
    public byte[] seal(CipherBird lib, byte[] key, byte[] aad, byte[] plaintext) {
        return seal.apply(lib, plaintext, key, aad);
    }

    @Override
    public byte[] open(CipherBird lib, byte[] key, byte[] aad, byte[] ciphertext) {
        return open.apply(lib, ciphertext, key, aad);
    }

    @Override
    public String toString() {
        return wireName;
    }
}
