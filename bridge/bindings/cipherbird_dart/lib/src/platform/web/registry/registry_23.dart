part of '../web_platform.dart';

final Map<String, Function> _registry23 = {
  'cipherbird_hmac_sha256':
      (
        Pointer<NativeType> msg,
        int msgLen,
        Pointer<NativeType> key,
        int keyLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_hmac_sha256', [
        msg.address.toJS,
        msgLen.toJS,
        key.address.toJS,
        keyLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_hmac_sha256_verify':
      (
        Pointer<NativeType> msg,
        int msgLen,
        Pointer<NativeType> mac,
        int macLen,
        Pointer<NativeType> key,
        int keyLen,
      ) => WebEngine.current.callInt('_cbw_cipherbird_hmac_sha256_verify', [
        msg.address.toJS,
        msgLen.toJS,
        mac.address.toJS,
        macLen.toJS,
        key.address.toJS,
        keyLen.toJS,
      ]),
  'cipherbird_hkdf_extract':
      (
        Pointer<NativeType> salt,
        int saltLen,
        Pointer<NativeType> ikm,
        int ikmLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_hkdf_extract', [
        salt.address.toJS,
        saltLen.toJS,
        ikm.address.toJS,
        ikmLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_hkdf_expand':
      (
        Pointer<NativeType> prk,
        int prkLen,
        Pointer<NativeType> info,
        int infoLen,
        int outLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_hkdf_expand', [
        prk.address.toJS,
        prkLen.toJS,
        info.address.toJS,
        infoLen.toJS,
        outLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_hkdf_derive':
      (
        Pointer<NativeType> ikm,
        int ikmLen,
        Pointer<NativeType> salt,
        int saltLen,
        Pointer<NativeType> info,
        int infoLen,
        int outLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_hkdf_derive', [
        ikm.address.toJS,
        ikmLen.toJS,
        salt.address.toJS,
        saltLen.toJS,
        info.address.toJS,
        infoLen.toJS,
        outLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_kem_encaps_free': (Pointer<NativeType> r) => WebEngine.current
      .callVoid('_cbw_cipherbird_kem_encaps_free', [r.address.toJS]),
  'cipherbird_ml_kem_keygen': (int level, Pointer<NativeType> out) => WebEngine
      .current
      .callInt('_cbw_cipherbird_ml_kem_keygen', [level.toJS, out.address.toJS]),
};
