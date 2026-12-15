package bench;

import cipherbird.CipherBird;
import java.util.Arrays;

/** CipherBird's JVM binding as a FlowStack. */
public final class CipherBirdStack implements FlowStack {
    /** How the flows use the binding. */
    public static final String NOTES = "JVM binding; it takes whole arrays, so a range of a buffer is copied first; "
            + "the hybrid KEM is the binding's own, X25519 with ML-KEM-768";

    private final CipherBird cb;
    private final CipherBird.KeyPair ed;
    private final CipherBird.KeyPair kem;
    private final CipherBird.KeyPair p256;

    /** Fresh keys on an initialised engine. */
    public CipherBirdStack(CipherBird cb) {
        this.cb = cb;
        ed = cb.ed25519Keygen();
        kem = cb.hybridKemKeygen();
        p256 = cb.p256Available() ? cb.p256GenerateKey() : null;
    }

    private static byte[] range(byte[] data, int from, int length) {
        return length == data.length ? data : Arrays.copyOfRange(data, from, from + length);
    }

    @Override
    public byte[] derive(byte[] password, byte[] salt) {
        return cb.argon2idDerive(password, salt, Sizes.KEY, 3, 65536L * 1024);
    }

    @Override
    public byte[] seal(byte[] key, byte[] data, int from, int length) {
        return cb.aes256gcmEncrypt(range(data, from, length), key);
    }

    @Override
    public byte[] open(byte[] key, byte[] data, int from, int length) {
        return cb.aes256gcmDecrypt(range(data, from, length), key);
    }

    @Override
    public byte[] sha256(byte[] data, int from, int length) {
        return cb.sha256(range(data, from, length));
    }

    @Override
    public byte[] sign(byte[] msg) {
        return cb.ed25519Sign(msg, ed.secretKey());
    }

    @Override
    public boolean verify(byte[] msg, byte[] sig) {
        return cb.ed25519Verify(msg, sig, ed.publicKey());
    }

    @Override
    public Encapsulated encaps() {
        CipherBird.Encaps sent = cb.hybridKemEncapsulate(kem.publicKey());
        return new Encapsulated(sent.ciphertext(), sent.sharedSecret());
    }

    @Override
    public byte[] decaps(byte[] ciphertext) {
        return cb.hybridKemDecapsulate(ciphertext, kem.secretKey());
    }

    @Override
    public boolean hasP256() {
        return p256 != null;
    }

    @Override
    public byte[] signP256(byte[] msg) {
        return cb.p256Sign(p256.secretKey(), msg);
    }

    @Override
    public boolean verifyP256(byte[] msg, byte[] sig) {
        return cb.p256Verify(p256.publicKey(), msg, sig);
    }
}
