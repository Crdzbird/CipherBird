part of '../web_platform.dart';

final Map<String, Function> _registry57 = {
  'cipherbird_fips_hkdf':
      (
        int hash,
        Pointer<NativeType> ikm,
        int ikmLen,
        Pointer<NativeType> salt,
        int saltLen,
        Pointer<NativeType> info,
        int infoLen,
        int outLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_fips_hkdf', [
        hash.toJS,
        ikm.address.toJS,
        ikmLen.toJS,
        salt.address.toJS,
        saltLen.toJS,
        info.address.toJS,
        infoLen.toJS,
        outLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_fips_pbkdf2':
      (
        int hash,
        Pointer<NativeType> password,
        int passwordLen,
        Pointer<NativeType> salt,
        int saltLen,
        int iterations,
        int outLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_fips_pbkdf2', [
        hash.toJS,
        password.address.toJS,
        passwordLen.toJS,
        salt.address.toJS,
        saltLen.toJS,
        iterations.toJS,
        outLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_fips_random': (int n, Pointer<NativeType> out) => WebEngine
      .current
      .callInt('_cbw_cipherbird_fips_random', [n.toJS, out.address.toJS]),
  'cipherbird_fips_aes_gcm_encrypt':
      (
        Pointer<NativeType> key,
        int keyLen,
        Pointer<NativeType> pt,
        int ptLen,
        Pointer<NativeType> aad,
        int aadLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_fips_aes_gcm_encrypt', [
        key.address.toJS,
        keyLen.toJS,
        pt.address.toJS,
        ptLen.toJS,
        aad.address.toJS,
        aadLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_fips_aes_gcm_decrypt':
      (
        Pointer<NativeType> key,
        int keyLen,
        Pointer<NativeType> wire,
        int wireLen,
        Pointer<NativeType> aad,
        int aadLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_fips_aes_gcm_decrypt', [
        key.address.toJS,
        keyLen.toJS,
        wire.address.toJS,
        wireLen.toJS,
        aad.address.toJS,
        aadLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_fips_p256_keygen': (Pointer<NativeType> out) => WebEngine.current
      .callInt('_cbw_cipherbird_fips_p256_keygen', [out.address.toJS]),
};
