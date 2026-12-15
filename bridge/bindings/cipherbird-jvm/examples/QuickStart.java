import cipherbird.CipherBird;

import java.nio.charset.StandardCharsets;
import java.util.HexFormat;

/** Hash, encrypt and sign with CipherBird; the README's quick start. */
public final class QuickStart {
    public static void main(String[] args) {
        try (CipherBird cb = new CipherBird()) {
            byte[] message = "attack at dawn".getBytes(StandardCharsets.UTF_8);

            byte[] digest = cb.sha256(message);
            System.out.println("sha256:    " + HexFormat.of().formatHex(digest));

            byte[] key = cb.randomBytes(32);
            byte[] sealed = cb.xchacha20Encrypt(message, key);
            byte[] opened = cb.xchacha20Decrypt(sealed, key);
            System.out.println("decrypted: " + new String(opened, StandardCharsets.UTF_8));

            try (CipherBird.KeyPair signer = cb.ed25519Keygen()) {
                byte[] signature = cb.ed25519Sign(message, signer.secretKey());
                System.out.println("verified:  " + cb.ed25519Verify(message, signature, signer.publicKey()));
            }
        }
    }
}
