part of '../web_platform.dart';

final Map<String, Function> _registry55 = {
  'cipherbird_fips_pbkdf2':
      (
        int hash,
        Pointer<NativeType> password,
        int passwordLen,
        Pointer<NativeType> salt,
        int saltLen,
        int iterations,
        int outLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_fips_pbkdf2',
        [
          hash.toJS,
          password.address.toJS,
          passwordLen.toJS,
          salt.address.toJS,
          saltLen.toJS,
          iterations.toJS,
          outLen.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_fips_random': (int n) => WebEngine.current.callStruct(
    '_cbw_cipherbird_fips_random',
    [n.toJS],
    CipherBirdBufferResult.size,
    CipherBirdBufferResult._new,
  ),
  'cipherbird_fips_aes_gcm_encrypt':
      (
        Pointer<NativeType> key,
        int keyLen,
        Pointer<NativeType> pt,
        int ptLen,
        Pointer<NativeType> aad,
        int aadLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_fips_aes_gcm_encrypt',
        [
          key.address.toJS,
          keyLen.toJS,
          pt.address.toJS,
          ptLen.toJS,
          aad.address.toJS,
          aadLen.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_fips_aes_gcm_decrypt':
      (
        Pointer<NativeType> key,
        int keyLen,
        Pointer<NativeType> wire,
        int wireLen,
        Pointer<NativeType> aad,
        int aadLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_fips_aes_gcm_decrypt',
        [
          key.address.toJS,
          keyLen.toJS,
          wire.address.toJS,
          wireLen.toJS,
          aad.address.toJS,
          aadLen.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_fips_p256_keygen': () => WebEngine.current.callStruct(
    '_cbw_cipherbird_fips_p256_keygen',
    [],
    CipherBirdKeyPair.size,
    CipherBirdKeyPair._new,
  ),
};
