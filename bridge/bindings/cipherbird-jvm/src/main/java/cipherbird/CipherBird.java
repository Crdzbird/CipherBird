package cipherbird;

import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import static java.lang.foreign.ValueLayout.*;

/**
 * CipherBird JVM binding (Java FFM / Panama). The native library is loaded
 * automatically from the bundled resource via {@link NativeLoader}; no path
 * needed. Exposes a focused surface (hashing, symmetric, hybrid post-quantum
 * KEM); the full C ABI can be bound the same way.
 *
 * <p>A failed engine call throws {@link CipherBirdException}, whose
 * {@link CipherBirdException#status()} is one of the {@link CipherBirdStatus}
 * codes and whose message is the engine's description of the failure.
 */
public final class CipherBird implements AutoCloseable {
    /** Holds only the library handle; every call gets its own {@link Scratch}. */
    private final Arena arena = Arena.ofConfined();

    /**
     * One call's native scratch: a confined arena whose blocks are overwritten
     * with zeros before the arena closes, so key and password copies handed to
     * the engine do not outlive the call.
     */
    private static final class Scratch implements AutoCloseable {
        final Arena arena = Arena.ofConfined();
        private final java.util.List<MemorySegment> blocks = new java.util.ArrayList<>();

        MemorySegment bytes(byte[] b) {
            MemorySegment m = arena.allocate(b.length == 0 ? 1 : b.length);
            MemorySegment.copy(b, 0, m, JAVA_BYTE, 0, b.length);
            blocks.add(m);
            return m;
        }

        /** A NUL-terminated copy of UTF-8 bytes, for const char* parameters. */
        MemorySegment utf8z(byte[] b) {
            MemorySegment m = arena.allocate(b.length + 1);
            MemorySegment.copy(b, 0, m, JAVA_BYTE, 0, b.length);
            m.set(JAVA_BYTE, b.length, (byte) 0);
            blocks.add(m);
            return m;
        }

        MemorySegment utf8(String s) { return utf8z(s.getBytes(java.nio.charset.StandardCharsets.UTF_8)); }

        MemorySegment alloc(MemoryLayout layout) {
            MemorySegment m = arena.allocate(layout);
            blocks.add(m);
            return m;
        }

        @Override public void close() {
            for (MemorySegment m : blocks) m.fill((byte) 0);
            arena.close();
        }
    }
    private final Linker linker = Linker.nativeLinker();
    private final SymbolLookup lib;

    static final GroupLayout BUF = MemoryLayout.structLayout(ADDRESS.withName("data"), JAVA_LONG.withName("len"));
    static final GroupLayout KP  = MemoryLayout.structLayout(BUF.withName("pub"), BUF.withName("sec"));
    static final GroupLayout KEM = MemoryLayout.structLayout(BUF.withName("ct"), BUF.withName("ss"));
    static final long B = BUF.byteSize();

    private final MethodHandle init, version, abiVersion, features, lastError, random, sha256, hyKg, hyEn, hyDe,
            bufFree, kpFree, kemFree;
    /* Primitives the composable Recipe pipeline is built from. */
    private final MethodHandle argon2idDerive, hkdfDerive,
            xEnc, xDec, aesEnc, aesDec, cmtEnc, cmtDec, molSeal, molOpen,
            edKg, edKgSeed, edSign, edVerify, hySigKg, hySigSign, hySigVerify,
            entFromFileDet, entSymKey, entFree, stegoEmbed, stegoExtract, fecEnc, fecDec;

    public CipherBird() {
        lib = SymbolLookup.libraryLookup(NativeLoader.extract(), arena);
        init    = h("cipherbird_init", FunctionDescriptor.of(JAVA_INT));
        version = h("cipherbird_version", FunctionDescriptor.of(ADDRESS));
        abiVersion = h("cipherbird_abi_version", FunctionDescriptor.of(JAVA_INT));
        features = h("cipherbird_features", FunctionDescriptor.of(JAVA_INT));
        lastError = h("cipherbird_last_error", FunctionDescriptor.of(ADDRESS));
        random  = h("cipherbird_random_bytes", FunctionDescriptor.of(JAVA_INT, JAVA_LONG, ADDRESS));
        sha256  = h("cipherbird_sha256", FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_LONG, ADDRESS));
        hyKg    = h("cipherbird_hybrid_kem_keygen", FunctionDescriptor.of(JAVA_INT, ADDRESS));
        hyEn    = h("cipherbird_hybrid_kem_encapsulate", FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_LONG, ADDRESS));
        hyDe    = h("cipherbird_hybrid_kem_decapsulate",
                FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS));
        bufFree = h("cipherbird_buffer_free", FunctionDescriptor.ofVoid(ADDRESS));
        kpFree  = h("cipherbird_keypair_free", FunctionDescriptor.ofVoid(ADDRESS));
        kemFree = h("cipherbird_kem_encaps_free", FunctionDescriptor.ofVoid(ADDRESS));

        argon2idDerive = h("cipherbird_argon2id_derive",
                FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_LONG, JAVA_LONG, JAVA_LONG, JAVA_LONG, ADDRESS));
        hkdfDerive = h("cipherbird_hkdf_derive",
                FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG, JAVA_LONG, ADDRESS));
        FunctionDescriptor aead = FunctionDescriptor.of(JAVA_INT,
                ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS);
        xEnc = h("cipherbird_xchacha20_encrypt", aead);
        xDec = h("cipherbird_xchacha20_decrypt", aead);
        aesEnc = h("cipherbird_aes256gcm_encrypt", aead);
        aesDec = h("cipherbird_aes256gcm_decrypt", aead);
        cmtEnc = h("cipherbird_committing_encrypt", aead);
        cmtDec = h("cipherbird_committing_decrypt", aead);
        molSeal = h("cipherbird_molecular_seal_with_key", aead);
        molOpen = h("cipherbird_molecular_open_with_key", aead);
        FunctionDescriptor sign = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS);
        FunctionDescriptor verify = FunctionDescriptor.of(JAVA_INT,
                ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG);
        edKg = h("cipherbird_ed25519_keygen", FunctionDescriptor.of(JAVA_INT, ADDRESS));
        edKgSeed = h("cipherbird_ed25519_keygen_from_seed", FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_LONG, ADDRESS));
        edSign = h("cipherbird_ed25519_sign", sign);
        edVerify = h("cipherbird_ed25519_verify", verify);
        hySigKg = h("cipherbird_hybrid_sig_keygen", FunctionDescriptor.of(JAVA_INT, ADDRESS));
        hySigSign = h("cipherbird_hybrid_sig_sign", sign);
        hySigVerify = h("cipherbird_hybrid_sig_verify", verify);
        entFromFileDet = h("cipherbird_entropy_from_file_deterministic", FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
        entSymKey = h("cipherbird_entropy_symmetric_key", FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
        entFree = h("cipherbird_entropy_free", FunctionDescriptor.ofVoid(ADDRESS));
        stegoEmbed = h("cipherbird_stego_embed", FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_LONG, ADDRESS));
        stegoExtract = h("cipherbird_stego_extract", FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
        fecEnc = h("cipherbird_fec_encode", FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_LONG, JAVA_INT, ADDRESS));
        fecDec = h("cipherbird_fec_decode", FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_LONG, JAVA_INT, JAVA_LONG, ADDRESS));
    }

    /** One native call made with its own {@link Scratch}. */
    @FunctionalInterface
    private interface NativeCall<T> {
        T run(Scratch sc) throws Throwable;
    }

    /**
     * Runs {@code body} with a fresh scratch arena. A {@link CipherBirdException}
     * or any other unchecked exception passes through unchanged; the checked
     * {@code Throwable} that {@code MethodHandle.invoke} declares is wrapped.
     */
    private static <T> T call(NativeCall<T> body) {
        try (Scratch sc = new Scratch()) {
            return body.run(sc);
        } catch (RuntimeException | Error e) {
            throw e;
        } catch (Throwable t) {
            throw new IllegalStateException("cipherbird: native call failed", t);
        }
    }

    /**
     * The exception for a failed call: the status and the engine's message for
     * it. Call it right after the failing call, on the same thread: the message
     * is thread-local and the next engine call replaces it.
     */
    private CipherBirdException failure(int status) throws Throwable {
        MemorySegment msg = (MemorySegment) lastError.invoke();
        String text = msg.address() == 0 ? "" : msg.reinterpret(Long.MAX_VALUE).getString(0);
        return new CipherBirdException(status, text);
    }

    /** Throws the typed error unless {@code status} is OK. */
    private void check(int status) throws Throwable {
        if (status != CipherBirdStatus.OK) throw failure(status);
    }

    /**
     * The outcome of a check: true when it holds, false when it does not or
     * when an argument is malformed (as before ABI v4); any other status means
     * the check could not be made and throws.
     */
    private boolean holds(int status) throws Throwable {
        return switch (status) {
            case CipherBirdStatus.OK -> true;
            case CipherBirdStatus.VERIFY, CipherBirdStatus.ARGUMENT, CipherBirdStatus.FORMAT -> false;
            default -> throw failure(status);
        };
    }

    /** Checks the status, then copies the CryptoBuffer at {@code out} and frees it. */
    private byte[] take(int status, MemorySegment out) throws Throwable {
        check(status);
        try { return readBuf(out, 0); }
        finally { bufFree.invoke(out); }
    }

    /** Checks the status, then copies the CryptoKeyPair at {@code out} and frees it. */
    private KeyPair keypair(int status, MemorySegment out) throws Throwable {
        check(status);
        try { return new KeyPair(readBuf(out, 0), readBuf(out, B)); }
        finally { kpFree.invoke(out); }
    }

    /* Primitives used by Recipe */

    /**
     * Stretch a passphrase into a key with Argon2id. The UTF-8 copy and the
     * native copy are wiped; a Java String itself cannot be, so prefer the
     * byte[] overload when the passphrase is held as bytes.
     */
    public byte[] argon2idDerive(String password, byte[] salt, int keyLen, long ops, long memoryBytes) {
        byte[] pw = password.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        try { return argon2idDerive(pw, salt, keyLen, ops, memoryBytes); }
        finally { java.util.Arrays.fill(pw, (byte) 0); }
    }

    /** {@link #argon2idDerive(String, byte[], int, long, long)} for a passphrase held as bytes. */
    public byte[] argon2idDerive(byte[] password, byte[] salt, int keyLen, long ops, long memoryBytes) {
        return call(sc -> {
            MemorySegment out = sc.alloc(BUF);
            return take((int) argon2idDerive.invoke(sc.utf8z(password),
                    sc.bytes(salt), (long) salt.length, (long) keyLen, ops, memoryBytes, out), out);
        });
    }

    /** One-shot HKDF: extract + expand to {@code outLen} bytes. */
    public byte[] hkdfDerive(byte[] ikm, byte[] salt, byte[] info, int outLen) {
        return call(sc -> {
            MemorySegment out = sc.alloc(BUF);
            return take((int) hkdfDerive.invoke(sc.bytes(ikm), (long) ikm.length,
                    sc.bytes(salt), (long) salt.length, sc.bytes(info), (long) info.length, (long) outLen, out), out);
        });
    }

    private byte[] aead(MethodHandle mh, byte[] data, byte[] key, byte[] aad) {
        return call(sc -> {
            MemorySegment out = sc.alloc(BUF);
            return take((int) mh.invoke(sc.bytes(data), (long) data.length,
                    sc.bytes(key), (long) key.length, sc.bytes(aad), (long) aad.length, out), out);
        });
    }

    public byte[] xchacha20Encrypt(byte[] pt, byte[] key, byte[] aad) { return aead(xEnc, pt, key, aad); }
    public byte[] xchacha20Decrypt(byte[] ct, byte[] key, byte[] aad) { return aead(xDec, ct, key, aad); }
    public byte[] aes256gcmEncrypt(byte[] pt, byte[] key, byte[] aad) { return aead(aesEnc, pt, key, aad); }
    public byte[] aes256gcmDecrypt(byte[] ct, byte[] key, byte[] aad) { return aead(aesDec, ct, key, aad); }
    public byte[] committingEncrypt(byte[] pt, byte[] key, byte[] aad) { return aead(cmtEnc, pt, key, aad); }
    public byte[] committingDecrypt(byte[] ct, byte[] key, byte[] aad) { return aead(cmtDec, ct, key, aad); }
    public byte[] molecularSealWithKey(byte[] pt, byte[] key, byte[] aad) { return aead(molSeal, pt, key, aad); }
    public byte[] molecularOpenWithKey(byte[] ct, byte[] key, byte[] aad) { return aead(molOpen, ct, key, aad); }

    private KeyPair keygen(MethodHandle mh) {
        return call(sc -> {
            MemorySegment out = sc.alloc(KP);
            return keypair((int) mh.invoke(out), out);
        });
    }

    private byte[] signWith(MethodHandle mh, byte[] msg, byte[] secretKey) {
        return call(sc -> {
            MemorySegment out = sc.alloc(BUF);
            return take((int) mh.invoke(sc.bytes(msg), (long) msg.length,
                    sc.bytes(secretKey), (long) secretKey.length, out), out);
        });
    }

    private boolean verifyWith(MethodHandle mh, byte[] msg, byte[] sig, byte[] publicKey) {
        return call(sc -> holds((int) mh.invoke(sc.bytes(msg), (long) msg.length, sc.bytes(sig), (long) sig.length,
                sc.bytes(publicKey), (long) publicKey.length)));
    }

    /** Ed25519 keypair from the OS CSPRNG. */
    public KeyPair ed25519Keygen() { return keygen(edKg); }

    /** Ed25519 keypair derived deterministically from a 32-byte seed. */
    public KeyPair ed25519KeygenFromSeed(byte[] seed) {
        return call(sc -> {
            MemorySegment out = sc.alloc(KP);
            return keypair((int) edKgSeed.invoke(sc.bytes(seed), (long) seed.length, out), out);
        });
    }

    public byte[] ed25519Sign(byte[] msg, byte[] secretKey) { return signWith(edSign, msg, secretKey); }

    /**
     * True when {@code sig} is a valid Ed25519 signature of {@code msg}; false
     * when it is not or an argument is malformed. Throws
     * {@link CipherBirdException} only when the check could not be made.
     */
    public boolean ed25519Verify(byte[] msg, byte[] sig, byte[] publicKey) {
        return verifyWith(edVerify, msg, sig, publicKey);
    }

    /** Ed25519 + ML-DSA-65 keypair: a forgery needs breaking both families. */
    public KeyPair hybridSigKeygen() { return keygen(hySigKg); }

    public byte[] hybridSigSign(byte[] msg, byte[] secretKey) { return signWith(hySigSign, msg, secretKey); }

    /** True when both halves of the hybrid signature verify; false as for {@link #ed25519Verify}. */
    public boolean hybridSigVerify(byte[] msg, byte[] sig, byte[] publicKey) {
        return verifyWith(hySigVerify, msg, sig, publicKey);
    }

    /**
     * Derive a 32-byte key deterministically from a media file; "the file is the
     * key". Reproducible on any machine; nothing is stored.
     *
     * <p>Uses the deterministic entropy path deliberately: {@code key_from_file}
     * mixes in fresh system entropy and so could never reopen its own envelope.
     */
    public byte[] keyFromFileDeterministic(String path) {
        return call(sc -> {
            MemorySegment handle = sc.alloc(ADDRESS);
            check((int) entFromFileDet.invoke(sc.utf8(path), handle));
            MemorySegment h = handle.get(ADDRESS, 0);
            try {
                MemorySegment out = sc.alloc(BUF);
                return take((int) entSymKey.invoke(h, out), out);
            } finally {
                entFree.invoke(h);
            }
        });
    }

    /** Hide {@code payload} inside a media carrier. */
    public void stegoEmbed(String coverPath, byte[] payload, String outputPath) {
        call(sc -> {
            check((int) stegoEmbed.invoke(sc.utf8(coverPath), sc.bytes(payload), (long) payload.length,
                    sc.utf8(outputPath)));
            return null;
        });
    }

    /** Recover a payload hidden by {@link #stegoEmbed}. */
    public byte[] stegoExtract(String stegoPath) {
        return call(sc -> {
            MemorySegment out = sc.alloc(BUF);
            return take((int) stegoExtract.invoke(sc.utf8(stegoPath), out), out);
        });
    }

    /** Forward-error-correct {@code data} under a scheme id (see {@link FecScheme}). */
    public byte[] fecEncode(byte[] data, int scheme) {
        return call(sc -> {
            MemorySegment out = sc.alloc(BUF);
            return take((int) fecEnc.invoke(sc.bytes(data), (long) data.length, scheme, out), out);
        });
    }

    /** Reverse {@link #fecEncode}, recovering {@code originalLength} bytes. */
    public byte[] fecDecode(byte[] data, int scheme, int originalLength) {
        return call(sc -> {
            MemorySegment out = sc.alloc(BUF);
            return take((int) fecDec.invoke(sc.bytes(data), (long) data.length, scheme, (long) originalLength, out), out);
        });
    }

    /** Start a {@link Recipe} at the given profile's settings. */
    public Recipe recipe(SecurityProfile profile) { return new Recipe(this, profile); }

    /** A {@link Recipe} using the strongest option at every choice. */
    public Recipe maximumSecurity() { return new Recipe(this, SecurityProfile.MAXIMUM); }


    private MethodHandle h(String name, FunctionDescriptor fd) {
        return linker.downcallHandle(lib.find(name).orElseThrow(() ->
                new IllegalStateException("symbol not found: " + name)), fd);
    }

    /* Read a CryptoBuffer (at struct offset off) into a byte[]. */
    private static byte[] readBuf(MemorySegment struct, long off) {
        MemorySegment data = struct.get(ADDRESS, off);
        long len = struct.get(JAVA_LONG, off + ADDRESS.byteSize());
        if (data.address() == 0 || len == 0) return new byte[0];
        return data.reinterpret(len).toArray(JAVA_BYTE);
    }

    /** Initializes the engine; throws {@link CipherBirdException} when it cannot start. */
    public void init() {
        call(sc -> {
            check((int) init.invoke());
            return null;
        });
    }

    public String version() {
        return call(sc -> ((MemorySegment) version.invoke()).reinterpret(Long.MAX_VALUE).getString(0));
    }

    /** The engine's C ABI version, (major &lt;&lt; 16) | minor, as an unsigned value. */
    public long abiVersion() {
        return call(sc -> Integer.toUnsignedLong((int) abiVersion.invoke()));
    }

    /** The algorithm families the loaded engine was built with. */
    public java.util.Set<EngineFeature> features() {
        int bits = call(sc -> (int) features.invoke());
        java.util.EnumSet<EngineFeature> out = java.util.EnumSet.noneOf(EngineFeature.class);
        for (EngineFeature f : EngineFeature.values()) {
            if ((bits & f.bit()) != 0) out.add(f);
        }
        return out;
    }

    /** True when the loaded engine was built with the given family. */
    public boolean has(EngineFeature feature) {
        return features().contains(feature);
    }

    public byte[] randomBytes(long n) {
        return call(sc -> {
            MemorySegment out = sc.alloc(BUF);
            return take((int) random.invoke(n, out), out);
        });
    }

    public byte[] sha256(byte[] msg) {
        return call(sc -> {
            MemorySegment out = sc.alloc(BUF);
            return take((int) sha256.invoke(sc.bytes(msg), (long) msg.length, out), out);
        });
    }

    public record KeyPair(byte[] publicKey, byte[] secretKey) {}
    public record Encaps(byte[] ciphertext, byte[] sharedSecret) {}

    public KeyPair hybridKemKeygen() { return keygen(hyKg); }

    public Encaps hybridKemEncapsulate(byte[] publicKey) {
        return call(sc -> {
            MemorySegment out = sc.alloc(KEM);
            check((int) hyEn.invoke(sc.bytes(publicKey), (long) publicKey.length, out));
            try { return new Encaps(readBuf(out, 0), readBuf(out, B)); }
            finally { kemFree.invoke(out); }
        });
    }

    public byte[] hybridKemDecapsulate(byte[] ciphertext, byte[] secretKey) {
        return call(sc -> {
            MemorySegment out = sc.alloc(BUF);
            return take((int) hyDe.invoke(sc.bytes(ciphertext), (long) ciphertext.length,
                    sc.bytes(secretKey), (long) secretKey.length, out), out);
        });
    }

    @Override public void close() { arena.close(); }
}
