part of '../web_platform.dart';

final Map<String, Function> _registry54 = {
  'cipherbird_fips_status': () => WebEngine.current.callStruct(
    '_cbw_cipherbird_fips_status',
    [],
    CipherBirdFipsStatus.size,
    CipherBirdFipsStatus._new,
  ),
  'cipherbird_fips_status_free': (Pointer<NativeType> s) => WebEngine.current
      .callVoid('_cbw_cipherbird_fips_status_free', [s.address.toJS]),
  'cipherbird_fips_digest': (int hash, Pointer<NativeType> data, int len) =>
      WebEngine.current.callStruct(
        '_cbw_cipherbird_fips_digest',
        [hash.toJS, data.address.toJS, len.toJS],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_fips_hmac':
      (
        int hash,
        Pointer<NativeType> key,
        int keyLen,
        Pointer<NativeType> data,
        int len,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_fips_hmac',
        [hash.toJS, key.address.toJS, keyLen.toJS, data.address.toJS, len.toJS],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_fips_hmac_verify':
      (
        int hash,
        Pointer<NativeType> key,
        int keyLen,
        Pointer<NativeType> data,
        int len,
        Pointer<NativeType> tag,
        int tagLen,
      ) => WebEngine.current.callInt('_cbw_cipherbird_fips_hmac_verify', [
        hash.toJS,
        key.address.toJS,
        keyLen.toJS,
        data.address.toJS,
        len.toJS,
        tag.address.toJS,
        tagLen.toJS,
      ]),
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
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_fips_hkdf',
        [
          hash.toJS,
          ikm.address.toJS,
          ikmLen.toJS,
          salt.address.toJS,
          saltLen.toJS,
          info.address.toJS,
          infoLen.toJS,
          outLen.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
};
