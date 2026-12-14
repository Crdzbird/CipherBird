package cipherbird;

import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import static java.lang.foreign.ValueLayout.*;

/**
 * CipherBird JVM binding (Java FFM / Panama). The native library is loaded
 * automatically from the bundled resource via {@link NativeLoader}; no path
 * needed. Exposes a focused surface (hashing, symmetric, hybrid post-quantum
 * KEM); the full C ABI can be bound the same way.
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
    static final GroupLayout RES = MemoryLayout.structLayout(BUF.withName("buf"), ADDRESS.withName("error"));
    static final GroupLayout KP  = MemoryLayout.structLayout(BUF.withName("pub"), BUF.withName("sec"));
    static final GroupLayout KEM = MemoryLayout.structLayout(BUF.withName("ct"), BUF.withName("ss"));
    /** CryptoResult { int ok; char* error; }; the int needs explicit padding before the pointer. */
    static final GroupLayout CRES = MemoryLayout.structLayout(
            JAVA_INT.withName("ok"), MemoryLayout.paddingLayout(4), ADDRESS.withName("error"));
    static final long B = BUF.byteSize();

    private final MethodHandle init, version, abiVersion, features, random, sha256, hyKg, hyEn, hyDe, bufFree, kpFree, kemFree, strFree;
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
        random  = h("cipherbird_random_bytes", FunctionDescriptor.of(RES, JAVA_LONG));
        sha256  = h("cipherbird_sha256", FunctionDescriptor.of(RES, ADDRESS, JAVA_LONG));
        hyKg    = h("cipherbird_hybrid_kem_keygen", FunctionDescriptor.of(KP));
        hyEn    = h("cipherbird_hybrid_kem_encapsulate", FunctionDescriptor.of(KEM, ADDRESS, JAVA_LONG, ADDRESS));
        hyDe    = h("cipherbird_hybrid_kem_decapsulate", FunctionDescriptor.of(RES, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG));
        bufFree = h("cipherbird_buffer_free", FunctionDescriptor.ofVoid(ADDRESS));
        kpFree  = h("cipherbird_keypair_free", FunctionDescriptor.ofVoid(ADDRESS));
        kemFree = h("cipherbird_kem_encaps_free", FunctionDescriptor.ofVoid(ADDRESS));
        strFree = h("cipherbird_str_free", FunctionDescriptor.ofVoid(ADDRESS));

        argon2idDerive = h("cipherbird_argon2id_derive",
                FunctionDescriptor.of(RES, ADDRESS, ADDRESS, JAVA_LONG, JAVA_LONG, JAVA_LONG, JAVA_LONG));
        hkdfDerive = h("cipherbird_hkdf_derive",
                FunctionDescriptor.of(RES, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG, JAVA_LONG));
        FunctionDescriptor aead = FunctionDescriptor.of(RES, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG);
        xEnc = h("cipherbird_xchacha20_encrypt", aead);
        xDec = h("cipherbird_xchacha20_decrypt", aead);
        aesEnc = h("cipherbird_aes256gcm_encrypt", aead);
        aesDec = h("cipherbird_aes256gcm_decrypt", aead);
        cmtEnc = h("cipherbird_committing_encrypt", aead);
        cmtDec = h("cipherbird_committing_decrypt", aead);
        molSeal = h("cipherbird_molecular_seal_with_key", aead);
        molOpen = h("cipherbird_molecular_open_with_key", aead);
        edKg = h("cipherbird_ed25519_keygen", FunctionDescriptor.of(KP));
        edKgSeed = h("cipherbird_ed25519_keygen_from_seed", FunctionDescriptor.of(KP, ADDRESS, JAVA_LONG));
        edSign = h("cipherbird_ed25519_sign", FunctionDescriptor.of(RES, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG));
        edVerify = h("cipherbird_ed25519_verify",
                FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG));
        hySigKg = h("cipherbird_hybrid_sig_keygen", FunctionDescriptor.of(KP));
        hySigSign = h("cipherbird_hybrid_sig_sign", FunctionDescriptor.of(RES, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG));
        hySigVerify = h("cipherbird_hybrid_sig_verify",
                FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG));
        entFromFileDet = h("cipherbird_entropy_from_file_deterministic", FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS));
        entSymKey = h("cipherbird_entropy_symmetric_key", FunctionDescriptor.of(RES, ADDRESS));
        entFree = h("cipherbird_entropy_free", FunctionDescriptor.ofVoid(ADDRESS));
        stegoEmbed = h("cipherbird_stego_embed", FunctionDescriptor.of(CRES, ADDRESS, ADDRESS, JAVA_LONG, ADDRESS));
        stegoExtract = h("cipherbird_stego_extract", FunctionDescriptor.of(RES, ADDRESS));
        fecEnc = h("cipherbird_fec_encode", FunctionDescriptor.of(RES, ADDRESS, JAVA_LONG, JAVA_INT));
        fecDec = h("cipherbird_fec_decode", FunctionDescriptor.of(RES, ADDRESS, JAVA_LONG, JAVA_INT, JAVA_LONG));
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
        try (Scratch sc = new Scratch()) {
            return consume(sc, (MemorySegment) argon2idDerive.invoke(sc.arena, sc.utf8z(password),
                    sc.bytes(salt), (long) salt.length, (long) keyLen, ops, memoryBytes));
        } catch (Throwable t) { throw new RuntimeException(t); }
    }

    /** One-shot HKDF: extract + expand to {@code outLen} bytes. */
    public byte[] hkdfDerive(byte[] ikm, byte[] salt, byte[] info, int outLen) {
        try (Scratch sc = new Scratch()) {
            return consume(sc, (MemorySegment) hkdfDerive.invoke(sc.arena, sc.bytes(ikm), (long) ikm.length,
                    sc.bytes(salt), (long) salt.length, sc.bytes(info), (long) info.length, (long) outLen));
        } catch (Throwable t) { throw new RuntimeException(t); }
    }

    private byte[] aead(MethodHandle mh, byte[] data, byte[] key, byte[] aad) {
        try (Scratch sc = new Scratch()) {
            return consume(sc, (MemorySegment) mh.invoke(sc.arena, sc.bytes(data), (long) data.length,
                    sc.bytes(key), (long) key.length, sc.bytes(aad), (long) aad.length));
        } catch (Throwable t) { throw new RuntimeException(t); }
    }

    public byte[] xchacha20Encrypt(byte[] pt, byte[] key, byte[] aad) { return aead(xEnc, pt, key, aad); }
    public byte[] xchacha20Decrypt(byte[] ct, byte[] key, byte[] aad) { return aead(xDec, ct, key, aad); }
    public byte[] aes256gcmEncrypt(byte[] pt, byte[] key, byte[] aad) { return aead(aesEnc, pt, key, aad); }
    public byte[] aes256gcmDecrypt(byte[] ct, byte[] key, byte[] aad) { return aead(aesDec, ct, key, aad); }
    public byte[] committingEncrypt(byte[] pt, byte[] key, byte[] aad) { return aead(cmtEnc, pt, key, aad); }
    public byte[] committingDecrypt(byte[] ct, byte[] key, byte[] aad) { return aead(cmtDec, ct, key, aad); }
    public byte[] molecularSealWithKey(byte[] pt, byte[] key, byte[] aad) { return aead(molSeal, pt, key, aad); }
    public byte[] molecularOpenWithKey(byte[] ct, byte[] key, byte[] aad) { return aead(molOpen, ct, key, aad); }

    private KeyPair keypair(Scratch sc, MemorySegment kp) {
        try {
            byte[] pub = readBuf(kp, 0), sec = readBuf(kp, B);
            kpFree.invoke(kp);
            return new KeyPair(pub, sec);
        } catch (Throwable t) { throw new RuntimeException(t); }
    }

    /** Ed25519 keypair from the OS CSPRNG. */
    public KeyPair ed25519Keygen() {
        try (Scratch sc = new Scratch()) { return keypair(sc, (MemorySegment) edKg.invoke(sc.arena)); }
        catch (Throwable t) { throw new RuntimeException(t); }
    }

    /** Ed25519 keypair derived deterministically from a 32-byte seed. */
    public KeyPair ed25519KeygenFromSeed(byte[] seed) {
        try (Scratch sc = new Scratch()) { return keypair(sc, (MemorySegment) edKgSeed.invoke(sc.arena, sc.bytes(seed), (long) seed.length)); }
        catch (Throwable t) { throw new RuntimeException(t); }
    }

    public byte[] ed25519Sign(byte[] msg, byte[] secretKey) {
        try (Scratch sc = new Scratch()) {
            return consume(sc, (MemorySegment) edSign.invoke(sc.arena, sc.bytes(msg), (long) msg.length,
                    sc.bytes(secretKey), (long) secretKey.length));
        } catch (Throwable t) { throw new RuntimeException(t); }
    }

    public boolean ed25519Verify(byte[] msg, byte[] sig, byte[] publicKey) {
        try (Scratch sc = new Scratch()) {
            return (int) edVerify.invoke(sc.bytes(msg), (long) msg.length, sc.bytes(sig), (long) sig.length,
                    sc.bytes(publicKey), (long) publicKey.length) == 1;
        } catch (Throwable t) { throw new RuntimeException(t); }
    }

    /** Ed25519 + ML-DSA-65 keypair: a forgery needs breaking both families. */
    public KeyPair hybridSigKeygen() {
        try (Scratch sc = new Scratch()) { return keypair(sc, (MemorySegment) hySigKg.invoke(sc.arena)); }
        catch (Throwable t) { throw new RuntimeException(t); }
    }

    public byte[] hybridSigSign(byte[] msg, byte[] secretKey) {
        try (Scratch sc = new Scratch()) {
            return consume(sc, (MemorySegment) hySigSign.invoke(sc.arena, sc.bytes(msg), (long) msg.length,
                    sc.bytes(secretKey), (long) secretKey.length));
        } catch (Throwable t) { throw new RuntimeException(t); }
    }

    public boolean hybridSigVerify(byte[] msg, byte[] sig, byte[] publicKey) {
        try (Scratch sc = new Scratch()) {
            return (int) hySigVerify.invoke(sc.bytes(msg), (long) msg.length, sc.bytes(sig), (long) sig.length,
                    sc.bytes(publicKey), (long) publicKey.length) == 1;
        } catch (Throwable t) { throw new RuntimeException(t); }
    }

    /**
     * Derive a 32-byte key deterministically from a media file; "the file is the
     * key". Reproducible on any machine; nothing is stored.
     *
     * <p>Uses the deterministic entropy path deliberately: {@code key_from_file}
     * mixes in fresh system entropy and so could never reopen its own envelope.
     */
    public byte[] keyFromFileDeterministic(String path) {
        try (Scratch sc = new Scratch()) {
            MemorySegment err = sc.alloc(ADDRESS);
            MemorySegment h = (MemorySegment) entFromFileDet.invoke(sc.utf8(path), err);
            MemorySegment e = err.get(ADDRESS, 0);
            if (e.address() != 0) {
                String msg = e.reinterpret(Long.MAX_VALUE).getString(0);
                strFree.invoke(e);
                throw new RuntimeException(msg);
            }
            if (h.address() == 0) throw new RuntimeException("cipherbird: entropy handle allocation failed");
            try { return consume(sc, (MemorySegment) entSymKey.invoke(sc.arena, h)); }
            finally { entFree.invoke(h); }
        } catch (Throwable t) { throw new RuntimeException(t); }
    }

    /** Hide {@code payload} inside a media carrier. */
    public void stegoEmbed(String coverPath, byte[] payload, String outputPath) {
        try (Scratch sc = new Scratch()) {
            MemorySegment r = (MemorySegment) stegoEmbed.invoke(sc.arena, sc.utf8(coverPath),
                    sc.bytes(payload), (long) payload.length, sc.utf8(outputPath));
            if (r.get(JAVA_INT, 0) != 1) {
                MemorySegment e = r.get(ADDRESS, CRES.byteOffset(MemoryLayout.PathElement.groupElement("error")));
                String msg = e.address() != 0 ? e.reinterpret(Long.MAX_VALUE).getString(0) : "stego embed failed";
                if (e.address() != 0) strFree.invoke(e);
                throw new RuntimeException(msg);
            }
        } catch (Throwable t) { throw new RuntimeException(t); }
    }

    /** Recover a payload hidden by {@link #stegoEmbed}. */
    public byte[] stegoExtract(String stegoPath) {
        try (Scratch sc = new Scratch()) { return consume(sc, (MemorySegment) stegoExtract.invoke(sc.arena, sc.utf8(stegoPath))); }
        catch (Throwable t) { throw new RuntimeException(t); }
    }

    /** Forward-error-correct {@code data} under a scheme id (see {@link FecScheme}). */
    public byte[] fecEncode(byte[] data, int scheme) {
        try (Scratch sc = new Scratch()) { return consume(sc, (MemorySegment) fecEnc.invoke(sc.arena, sc.bytes(data), (long) data.length, scheme)); }
        catch (Throwable t) { throw new RuntimeException(t); }
    }

    /** Reverse {@link #fecEncode}, recovering {@code originalLength} bytes. */
    public byte[] fecDecode(byte[] data, int scheme, int originalLength) {
        try (Scratch sc = new Scratch()) {
            return consume(sc, (MemorySegment) fecDec.invoke(sc.arena, sc.bytes(data), (long) data.length,
                    scheme, (long) originalLength));
        } catch (Throwable t) { throw new RuntimeException(t); }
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
    private byte[] readBuf(MemorySegment structByVal, long off) {
        MemorySegment data = structByVal.get(ADDRESS, off);
        long len = structByVal.get(JAVA_LONG, off + ADDRESS.byteSize());
        if (data.address() == 0 || len == 0) return new byte[0];
        return data.reinterpret(len).toArray(JAVA_BYTE);
    }

    /* Consume a CryptoBufferResult: throw on error, else copy + free the buffer. */
    private byte[] consume(Scratch sc, MemorySegment res) {
        byte[] out = readBuf(res, 0);
        MemorySegment err = res.get(ADDRESS, RES.byteOffset(MemoryLayout.PathElement.groupElement("error")));
        if (out.length == 0 && err.address() != 0) {
            String msg = err.reinterpret(Long.MAX_VALUE).getString(0);
            try { strFree.invoke(err); } catch (Throwable ignored) {}
            throw new RuntimeException(msg);
        }
        try {
            MemorySegment bufCopy = sc.alloc(BUF);
            MemorySegment.copy(res, 0, bufCopy, 0, B);
            bufFree.invoke(bufCopy);
        } catch (Throwable t) { throw new RuntimeException(t); }
        return out;
    }

    public void init() {
        try { if ((int) init.invoke() != 0) throw new RuntimeException("cipherbird init failed"); }
        catch (Throwable t) { throw new RuntimeException(t); }
    }

    public String version() {
        try { return ((MemorySegment) version.invoke()).reinterpret(Long.MAX_VALUE).getString(0); }
        catch (Throwable t) { throw new RuntimeException(t); }
    }

    /** The engine's C ABI version, (major &lt;&lt; 16) | minor, as an unsigned value. */
    public long abiVersion() {
        try { return Integer.toUnsignedLong((int) abiVersion.invoke()); }
        catch (Throwable t) { throw new RuntimeException(t); }
    }

    /** The algorithm families the loaded engine was built with. */
    public java.util.Set<EngineFeature> features() {
        int bits;
        try { bits = (int) features.invoke(); }
        catch (Throwable t) { throw new RuntimeException(t); }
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
        try (Scratch sc = new Scratch()) { return consume(sc, (MemorySegment) random.invoke(sc.arena, n)); }
        catch (Throwable t) { throw new RuntimeException(t); }
    }

    public byte[] sha256(byte[] msg) {
        try (Scratch sc = new Scratch()) { return consume(sc, (MemorySegment) sha256.invoke(sc.arena, sc.bytes(msg), (long) msg.length)); }
        catch (Throwable t) { throw new RuntimeException(t); }
    }

    public record KeyPair(byte[] publicKey, byte[] secretKey) {}
    public record Encaps(byte[] ciphertext, byte[] sharedSecret) {}

    public KeyPair hybridKemKeygen() {
        try (Scratch sc = new Scratch()) {
            MemorySegment kp = (MemorySegment) hyKg.invoke(sc.arena);
            byte[] pub = readBuf(kp, 0), sec = readBuf(kp, B);
            kpFree.invoke(kp);
            return new KeyPair(pub, sec);
        } catch (Throwable t) { throw new RuntimeException(t); }
    }

    public Encaps hybridKemEncapsulate(byte[] publicKey) {
        try (Scratch sc = new Scratch()) {
            MemorySegment err = sc.alloc(ADDRESS);
            MemorySegment r = (MemorySegment) hyEn.invoke(sc.arena, sc.bytes(publicKey), (long) publicKey.length, err);
            byte[] ct = readBuf(r, 0), ss = readBuf(r, B);
            kemFree.invoke(r);
            return new Encaps(ct, ss);
        } catch (Throwable t) { throw new RuntimeException(t); }
    }

    public byte[] hybridKemDecapsulate(byte[] ciphertext, byte[] secretKey) {
        try (Scratch sc = new Scratch()) {
            return consume(sc, (MemorySegment) hyDe.invoke(sc.arena, sc.bytes(ciphertext), (long) ciphertext.length,
                    sc.bytes(secretKey), (long) secretKey.length));
        } catch (Throwable t) { throw new RuntimeException(t); }
    }

    @Override public void close() { arena.close(); }
}
