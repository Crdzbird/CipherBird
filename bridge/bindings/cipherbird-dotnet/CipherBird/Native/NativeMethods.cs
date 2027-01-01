using System.Runtime.InteropServices;

namespace CipherBirdNet.Native;

/// <summary>
/// The C ABI functions this binding calls, as declared in
/// bridge/cipherbird_c.h. Byte inputs are borrowed pointers; outputs are
/// engine buffers released with the matching free function.
/// </summary>
internal static unsafe class NativeMethods
{
    private const string Lib = LibraryResolver.LibraryName;

    static NativeMethods()
    {
        NativeLibrary.SetDllImportResolver(typeof(NativeMethods).Assembly, LibraryResolver.Resolve);
    }

    [DllImport(Lib)] internal static extern int cipherbird_init();
    [DllImport(Lib)] internal static extern IntPtr cipherbird_version();
    [DllImport(Lib)] internal static extern uint cipherbird_abi_version();
    [DllImport(Lib)] internal static extern uint cipherbird_features();
    [DllImport(Lib)] internal static extern IntPtr cipherbird_last_error();
    [DllImport(Lib)] internal static extern void cipherbird_buffer_free(ref CryptoBuffer buffer);
    [DllImport(Lib)] internal static extern void cipherbird_keypair_free(ref CryptoKeyPair pair);
    [DllImport(Lib)] internal static extern void cipherbird_kem_encaps_free(ref CryptoKemEncapsResult result);

    [DllImport(Lib)] internal static extern int cipherbird_random_bytes(nuint n, out CryptoBuffer o);
    [DllImport(Lib)] internal static extern int cipherbird_true_random_bytes(nuint n, out CryptoBuffer o);
    [DllImport(Lib)] internal static extern int cipherbird_true_random_available();
    [DllImport(Lib)] internal static extern int cipherbird_secure_equal(byte* a, nuint aLen, byte* b, nuint bLen);

    [DllImport(Lib)] internal static extern int cipherbird_sha256(byte* m, nuint mLen, out CryptoBuffer o);
    [DllImport(Lib)] internal static extern int cipherbird_sha512(byte* m, nuint mLen, out CryptoBuffer o);
    [DllImport(Lib)] internal static extern int cipherbird_blake2b(byte* m, nuint mLen, byte* k, nuint kLen, out CryptoBuffer o);
    [DllImport(Lib)] internal static extern int cipherbird_blake3(byte* m, nuint mLen, nuint outLen, out CryptoBuffer o);
    [DllImport(Lib)] internal static extern int cipherbird_blake3_keyed(byte* m, nuint mLen, byte* k, nuint kLen, nuint outLen, out CryptoBuffer o);
    [DllImport(Lib)] internal static extern int cipherbird_blake3_derive_key(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string context, byte* ikm, nuint ikmLen, nuint outLen, out CryptoBuffer o);
    [DllImport(Lib)] internal static extern int cipherbird_hmac_sha256(byte* m, nuint mLen, byte* k, nuint kLen, out CryptoBuffer o);
    [DllImport(Lib)] internal static extern int cipherbird_hmac_sha256_verify(byte* m, nuint mLen, byte* mac, nuint macLen, byte* k, nuint kLen);
    [DllImport(Lib)] internal static extern int cipherbird_hmac_sha512(byte* m, nuint mLen, byte* k, nuint kLen, out CryptoBuffer o);
    [DllImport(Lib)] internal static extern int cipherbird_hmac_sha512_verify(byte* m, nuint mLen, byte* mac, nuint macLen, byte* k, nuint kLen);

    [DllImport(Lib)] internal static extern int cipherbird_hkdf_extract(byte* salt, nuint saltLen, byte* ikm, nuint ikmLen, out CryptoBuffer o);
    [DllImport(Lib)] internal static extern int cipherbird_hkdf_expand(byte* prk, nuint prkLen, byte* info, nuint infoLen, nuint outLen, out CryptoBuffer o);
    [DllImport(Lib)] internal static extern int cipherbird_hkdf_derive(
        byte* ikm, nuint ikmLen, byte* salt, nuint saltLen, byte* info, nuint infoLen, nuint outLen, out CryptoBuffer o);
    [DllImport(Lib)] internal static extern int cipherbird_argon2id_hash_str(byte* passwordZ, ulong ops, nuint mem, out CryptoBuffer o);
    [DllImport(Lib)] internal static extern int cipherbird_argon2id_verify_str(byte* passwordZ, byte* phcZ);
    [DllImport(Lib)] internal static extern int cipherbird_argon2id_derive(
        byte* passwordZ, byte* salt, nuint saltLen, nuint keyLen, ulong ops, nuint mem, out CryptoBuffer o);

    [DllImport(Lib)] internal static extern int cipherbird_aes256gcm_available();
    [DllImport(Lib)] internal static extern int cipherbird_xchacha20_encrypt(byte* pt, nuint ptLen, byte* k, nuint kLen, byte* aad, nuint aadLen, out CryptoBuffer o);
    [DllImport(Lib)] internal static extern int cipherbird_xchacha20_decrypt(byte* ct, nuint ctLen, byte* k, nuint kLen, byte* aad, nuint aadLen, out CryptoBuffer o);
    [DllImport(Lib)] internal static extern int cipherbird_aes256gcm_encrypt(byte* pt, nuint ptLen, byte* k, nuint kLen, byte* aad, nuint aadLen, out CryptoBuffer o);
    [DllImport(Lib)] internal static extern int cipherbird_aes256gcm_decrypt(byte* ct, nuint ctLen, byte* k, nuint kLen, byte* aad, nuint aadLen, out CryptoBuffer o);
    [DllImport(Lib)] internal static extern int cipherbird_committing_encrypt(byte* pt, nuint ptLen, byte* k, nuint kLen, byte* aad, nuint aadLen, out CryptoBuffer o);
    [DllImport(Lib)] internal static extern int cipherbird_committing_decrypt(byte* ct, nuint ctLen, byte* k, nuint kLen, byte* aad, nuint aadLen, out CryptoBuffer o);
    [DllImport(Lib)] internal static extern int cipherbird_molecular_seal_with_key(byte* pt, nuint ptLen, byte* k, nuint kLen, byte* aad, nuint aadLen, out CryptoBuffer o);
    [DllImport(Lib)] internal static extern int cipherbird_molecular_open_with_key(byte* ct, nuint ctLen, byte* k, nuint kLen, byte* aad, nuint aadLen, out CryptoBuffer o);

    [DllImport(Lib)] internal static extern int cipherbird_ed25519_keygen(out CryptoKeyPair o);
    [DllImport(Lib)] internal static extern int cipherbird_ed25519_keygen_from_seed(byte* seed, nuint seedLen, out CryptoKeyPair o);
    [DllImport(Lib)] internal static extern int cipherbird_ed25519_sign(byte* m, nuint mLen, byte* sk, nuint skLen, out CryptoBuffer o);
    [DllImport(Lib)] internal static extern int cipherbird_ed25519_verify(byte* m, nuint mLen, byte* sig, nuint sigLen, byte* pk, nuint pkLen);
    [DllImport(Lib)] internal static extern int cipherbird_x25519_keygen(out CryptoKeyPair o);
    [DllImport(Lib)] internal static extern int cipherbird_x25519_shared_secret(byte* sk, nuint skLen, byte* pk, nuint pkLen, out CryptoBuffer o);

    [DllImport(Lib)] internal static extern int cipherbird_ml_kem_keygen(int level, out CryptoKeyPair o);
    [DllImport(Lib)] internal static extern int cipherbird_ml_kem_encapsulate(byte* pk, nuint pkLen, int level, out CryptoKemEncapsResult o);
    [DllImport(Lib)] internal static extern int cipherbird_ml_kem_decapsulate(byte* ct, nuint ctLen, byte* sk, nuint skLen, int level, out CryptoBuffer o);
    [DllImport(Lib)] internal static extern int cipherbird_ml_dsa_keygen(int level, out CryptoKeyPair o);
    [DllImport(Lib)] internal static extern int cipherbird_ml_dsa_sign(byte* m, nuint mLen, byte* sk, nuint skLen, int level, out CryptoBuffer o);
    [DllImport(Lib)] internal static extern int cipherbird_ml_dsa_verify(byte* m, nuint mLen, byte* sig, nuint sigLen, byte* pk, nuint pkLen, int level);
    [DllImport(Lib)] internal static extern int cipherbird_hybrid_kem_keygen(out CryptoKeyPair o);
    [DllImport(Lib)] internal static extern int cipherbird_hybrid_kem_encapsulate(byte* pk, nuint pkLen, out CryptoKemEncapsResult o);
    [DllImport(Lib)] internal static extern int cipherbird_hybrid_kem_decapsulate(byte* ct, nuint ctLen, byte* sk, nuint skLen, out CryptoBuffer o);
    [DllImport(Lib)] internal static extern int cipherbird_hybrid_sig_keygen(out CryptoKeyPair o);
    [DllImport(Lib)] internal static extern int cipherbird_hybrid_sig_sign(byte* m, nuint mLen, byte* sk, nuint skLen, out CryptoBuffer o);
    [DllImport(Lib)] internal static extern int cipherbird_hybrid_sig_verify(byte* m, nuint mLen, byte* sig, nuint sigLen, byte* pk, nuint pkLen);

    [DllImport(Lib)] internal static extern int cipherbird_p256_available();
    [DllImport(Lib)] internal static extern int cipherbird_p256_keygen(out CryptoKeyPair o);
    [DllImport(Lib)] internal static extern int cipherbird_p256_public_key(byte* sk, nuint skLen, out CryptoBuffer o);
    [DllImport(Lib)] internal static extern int cipherbird_p256_sign(byte* sk, nuint skLen, byte* m, nuint mLen, out CryptoBuffer o);
    [DllImport(Lib)] internal static extern int cipherbird_p256_verify(byte* pk, nuint pkLen, byte* m, nuint mLen, byte* sig, nuint sigLen);
    [DllImport(Lib)] internal static extern int cipherbird_p256_import_pkcs8_der(byte* der, nuint derLen, out CryptoBuffer o);
    [DllImport(Lib)] internal static extern int cipherbird_p256_import_pkcs8_pem(byte* pem, nuint pemLen, out CryptoBuffer o);

    [DllImport(Lib)] internal static extern int cipherbird_bls_keygen(out CryptoKeyPair o);
    [DllImport(Lib)] internal static extern int cipherbird_bls_keygen_from_ikm(byte* ikm, nuint ikmLen, out CryptoKeyPair o);
    [DllImport(Lib)] internal static extern int cipherbird_bls_sign(byte* m, nuint mLen, byte* sk, nuint skLen, out CryptoBuffer o);
    [DllImport(Lib)] internal static extern int cipherbird_bls_verify(byte* m, nuint mLen, byte* sig, nuint sigLen, byte* pk, nuint pkLen);
    [DllImport(Lib)] internal static extern int cipherbird_bls_aggregate(byte** sigs, nuint* sigLens, nuint count, out CryptoBuffer o);
    [DllImport(Lib)] internal static extern int cipherbird_bls_aggregate_verify(
        byte** msgs, nuint* msgLens, byte** pks, nuint* pkLens, nuint count, byte* agg, nuint aggLen);

    [DllImport(Lib)] internal static extern int cipherbird_entropy_from_file_deterministic(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string path, out IntPtr handle);
    [DllImport(Lib)] internal static extern int cipherbird_entropy_symmetric_key(IntPtr handle, out CryptoBuffer o);
    [DllImport(Lib)] internal static extern void cipherbird_entropy_free(IntPtr handle);
    [DllImport(Lib)] internal static extern int cipherbird_stego_embed(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string cover, byte* payload, nuint payloadLen,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string output);
    [DllImport(Lib)] internal static extern int cipherbird_stego_extract(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string path, out CryptoBuffer o);
    [DllImport(Lib)] internal static extern int cipherbird_fec_encode(byte* data, nuint len, int scheme, out CryptoBuffer o);
    [DllImport(Lib)] internal static extern int cipherbird_fec_decode(byte* data, nuint len, int scheme, nuint originalLen, out CryptoBuffer o);
}
