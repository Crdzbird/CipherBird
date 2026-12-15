part of '../web_platform.dart';

final Map<String, Function> _registry41 = {
  'cipherbird_secp256k1_verify':
      (
        Pointer<NativeType> digest32,
        Pointer<NativeType> sig,
        int sigLen,
        Pointer<NativeType> publicKey,
        int pkLen,
      ) => WebEngine.current.callInt('_cbw_cipherbird_secp256k1_verify', [
        digest32.address.toJS,
        sig.address.toJS,
        sigLen.toJS,
        publicKey.address.toJS,
        pkLen.toJS,
      ]),
  'cipherbird_secp256k1_recover':
      (
        Pointer<NativeType> digest32,
        Pointer<NativeType> sig65,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_secp256k1_recover', [
        digest32.address.toJS,
        sig65.address.toJS,
        out.address.toJS,
      ]),
  'cipherbird_p256_available': () =>
      WebEngine.current.callInt('_cbw_cipherbird_p256_available', []),
  'cipherbird_p256_keygen': (Pointer<NativeType> out) => WebEngine.current
      .callInt('_cbw_cipherbird_p256_keygen', [out.address.toJS]),
  'cipherbird_p256_public_key':
      (Pointer<NativeType> secretKey, int skLen, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_p256_public_key', [
            secretKey.address.toJS,
            skLen.toJS,
            out.address.toJS,
          ]),
  'cipherbird_p256_sign':
      (
        Pointer<NativeType> secretKey,
        int skLen,
        Pointer<NativeType> message,
        int msgLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_p256_sign', [
        secretKey.address.toJS,
        skLen.toJS,
        message.address.toJS,
        msgLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_p256_verify':
      (
        Pointer<NativeType> publicKey,
        int pkLen,
        Pointer<NativeType> message,
        int msgLen,
        Pointer<NativeType> signature,
        int sigLen,
      ) => WebEngine.current.callInt('_cbw_cipherbird_p256_verify', [
        publicKey.address.toJS,
        pkLen.toJS,
        message.address.toJS,
        msgLen.toJS,
        signature.address.toJS,
        sigLen.toJS,
      ]),
  'cipherbird_p256_import_pkcs8_der':
      (Pointer<NativeType> der, int derLen, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_p256_import_pkcs8_der', [
            der.address.toJS,
            derLen.toJS,
            out.address.toJS,
          ]),
  'cipherbird_p256_import_pkcs8_pem':
      (Pointer<NativeType> pem, int pemLen, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_p256_import_pkcs8_pem', [
            pem.address.toJS,
            pemLen.toJS,
            out.address.toJS,
          ]),
};
