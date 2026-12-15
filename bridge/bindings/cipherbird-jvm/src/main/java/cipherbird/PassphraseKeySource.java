package cipherbird;

/** A passphrase stretched with Argon2id at the recipe's cost. */
final class PassphraseKeySource implements KeySource, Builtin {
    private final String passphrase;

    PassphraseKeySource(String passphrase) {
        this.passphrase = passphrase;
    }

    @Override
    public int id() {
        return 1;
    }

    @Override
    public String label() {
        return "passphrase";
    }

    @Override
    public byte[] deriveRoot(CipherBird lib, byte[] salt, long ops, long memory) {
        return lib.argon2idDerive(passphrase, salt, 32, ops, memory);
    }
}
