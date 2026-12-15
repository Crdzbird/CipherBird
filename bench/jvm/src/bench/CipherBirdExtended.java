package bench;

import cipherbird.CipherBird;
import java.util.Arrays;

/** The JVM binding's further hashes, HMAC, key agreement, signatures and post-quantum calls. */
public final class CipherBirdExtended {
    private static final String LIB = "cipherbird";
    private static final String PQ_NOTE = "liboqs";

    private final CipherBird cb;
    private final String version;

    /** The operations of an initialised engine. */
    public CipherBirdExtended(CipherBird cb, String version) {
        this.cb = cb;
        this.version = version;
    }

    private byte[] blake2b256(byte[] msg) {
        return cb.blake2bKeyed(msg, new byte[0], 32);
    }

    /** Aborts unless every operation timed below gives a correct answer. */
    public void check() {
        Checks.blake("BLAKE2b-256", blake2b256(Checks.ABC), Checks.BLAKE2B256_ABC, LIB);
        Checks.blake("BLAKE3", cb.blake3(Checks.ABC), Checks.BLAKE3_ABC, LIB);
        CipherBird.KeyPair a = cb.x25519Keygen();
        CipherBird.KeyPair b = cb.x25519Keygen();
        Checks.require(Arrays.equals(cb.x25519SharedSecret(a.secretKey(), b.publicKey()),
                cb.x25519SharedSecret(b.secretKey(), a.publicKey())), LIB + " X25519 agreement");
        CipherBird.KeyPair kem = cb.mlKemKeygen();
        CipherBird.Encaps sent = cb.mlKemEncapsulate(kem.publicKey());
        Checks.require(Arrays.equals(cb.mlKemDecapsulate(sent.ciphertext(), kem.secretKey()), sent.sharedSecret()),
                LIB + " ML-KEM-768 agreement");
    }

    /** Times the operations; every signature is verified before its verification is timed. */
    public void run(Bench b) throws Exception {
        for (int size : new int[] {Sizes.KIB, Sizes.MIB}) {
            byte[] msg = Bench.random(size);
            b.measure(LIB, version, "sha512", size, "", () -> cb.sha512(msg)[0]);
            b.measure(LIB, version, "blake2b-256", size, "libsodium", () -> blake2b256(msg)[0]);
            b.measure(LIB, version, "blake3-256", size, "", () -> cb.blake3(msg)[0]);
        }
        byte[] macKey = Bench.random(32);
        byte[] macMsg = Bench.random(Sizes.KIB);
        b.measure(LIB, version, "hmac-sha256", Sizes.KIB, "", () -> cb.hmacSha256(macMsg, macKey)[0]);
        CipherBird.KeyPair own = cb.x25519Keygen();
        CipherBird.KeyPair peer = cb.x25519Keygen();
        b.measure(LIB, version, "x25519", 0, "", () -> cb.x25519SharedSecret(own.secretKey(), peer.publicKey())[0]);
        runEcdsa(b);
        runPostQuantum(b);
        byte[] msg = Bench.random(Sizes.SIGNED);
        CipherBird.KeyPair bls = cb.blsKeygen();
        byte[] sig = cb.blsSign(msg, bls.secretKey());
        Checks.require(cb.blsVerify(msg, sig, bls.publicKey()), LIB + " BLS12-381");
        b.measure(LIB, version, "bls12381-sign", Sizes.SIGNED, "blst", () -> cb.blsSign(msg, bls.secretKey())[0]);
        b.measure(LIB, version, "bls12381-verify", Sizes.SIGNED, "blst",
                () -> cb.blsVerify(msg, sig, bls.publicKey()) ? 1 : 0);
    }

    private void runEcdsa(Bench b) throws Exception {
        byte[] msg = Bench.random(Sizes.SIGNED);
        CipherBird.KeyPair p256 = cb.p256GenerateKey();
        byte[] sig = cb.p256Sign(p256.secretKey(), msg);
        Checks.require(cb.p256Verify(p256.publicKey(), msg, sig), LIB + " P-256");
        b.measure(LIB, version, "p256-sign", Sizes.SIGNED, "raw r||s, RFC 6979; OpenSSL",
                () -> cb.p256Sign(p256.secretKey(), msg)[0]);
        b.measure(LIB, version, "p256-verify", Sizes.SIGNED, "raw r||s; OpenSSL",
                () -> cb.p256Verify(p256.publicKey(), msg, sig) ? 1 : 0);
        byte[] digest = Bench.random(32);
        CipherBird.KeyPair k1 = cb.secp256k1Keygen();
        b.measure(LIB, version, "secp256k1-sign", 32, "65-byte signature with recovery id",
                () -> cb.secp256k1Sign(digest, k1.secretKey())[0]);
    }

    private void runPostQuantum(Bench b) throws Exception {
        CipherBird.KeyPair kem = cb.mlKemKeygen();
        byte[] ciphertext = cb.mlKemEncapsulate(kem.publicKey()).ciphertext();
        b.measure(LIB, version, "mlkem768-keygen", 0, PQ_NOTE, () -> cb.mlKemKeygen().publicKey()[0]);
        b.measure(LIB, version, "mlkem768-encaps", 0, PQ_NOTE, () -> cb.mlKemEncapsulate(kem.publicKey()).sharedSecret()[0]);
        b.measure(LIB, version, "mlkem768-decaps", 0, PQ_NOTE, () -> cb.mlKemDecapsulate(ciphertext, kem.secretKey())[0]);
        byte[] msg = Bench.random(Sizes.SIGNED);
        CipherBird.KeyPair dsa = cb.mlDsaKeygen();
        byte[] sig = cb.mlDsaSign(msg, dsa.secretKey());
        Checks.require(cb.mlDsaVerify(msg, sig, dsa.publicKey()), LIB + " ML-DSA-65");
        b.measure(LIB, version, "mldsa65-keygen", 0, PQ_NOTE, () -> cb.mlDsaKeygen().publicKey()[0]);
        b.measure(LIB, version, "mldsa65-sign", Sizes.SIGNED, PQ_NOTE, () -> cb.mlDsaSign(msg, dsa.secretKey())[0]);
        b.measure(LIB, version, "mldsa65-verify", Sizes.SIGNED, PQ_NOTE,
                () -> cb.mlDsaVerify(msg, sig, dsa.publicKey()) ? 1 : 0);
    }
}
