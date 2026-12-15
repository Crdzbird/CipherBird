part of '../web_platform.dart';

final Map<String, Function> _registry24 = {
  'cipherbird_ml_kem_encapsulate':
      (
        Pointer<NativeType> publicKey,
        int pkLen,
        int level,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_ml_kem_encapsulate', [
        publicKey.address.toJS,
        pkLen.toJS,
        level.toJS,
        out.address.toJS,
      ]),
  'cipherbird_ml_kem_decapsulate':
      (
        Pointer<NativeType> ciphertext,
        int ctLen,
        Pointer<NativeType> secretKey,
        int skLen,
        int level,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_ml_kem_decapsulate', [
        ciphertext.address.toJS,
        ctLen.toJS,
        secretKey.address.toJS,
        skLen.toJS,
        level.toJS,
        out.address.toJS,
      ]),
  'cipherbird_hybrid_kem_keygen': (Pointer<NativeType> out) => WebEngine.current
      .callInt('_cbw_cipherbird_hybrid_kem_keygen', [out.address.toJS]),
  'cipherbird_hybrid_kem_encapsulate':
      (Pointer<NativeType> publicKey, int pkLen, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_hybrid_kem_encapsulate', [
            publicKey.address.toJS,
            pkLen.toJS,
            out.address.toJS,
          ]),
  'cipherbird_hybrid_kem_decapsulate':
      (
        Pointer<NativeType> ciphertext,
        int ctLen,
        Pointer<NativeType> secretKey,
        int skLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_hybrid_kem_decapsulate', [
        ciphertext.address.toJS,
        ctLen.toJS,
        secretKey.address.toJS,
        skLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_sntrup_x25519_keygen': (Pointer<NativeType> out) => WebEngine
      .current
      .callInt('_cbw_cipherbird_sntrup_x25519_keygen', [out.address.toJS]),
  'cipherbird_sntrup_x25519_encapsulate':
      (Pointer<NativeType> publicKey, int pkLen, Pointer<NativeType> out) =>
          WebEngine.current.callInt(
            '_cbw_cipherbird_sntrup_x25519_encapsulate',
            [publicKey.address.toJS, pkLen.toJS, out.address.toJS],
          ),
  'cipherbird_sntrup_x25519_decapsulate':
      (
        Pointer<NativeType> ciphertext,
        int ctLen,
        Pointer<NativeType> secretKey,
        int skLen,
        Pointer<NativeType> out,
      ) => WebEngine.current
          .callInt('_cbw_cipherbird_sntrup_x25519_decapsulate', [
            ciphertext.address.toJS,
            ctLen.toJS,
            secretKey.address.toJS,
            skLen.toJS,
            out.address.toJS,
          ]),
  'cipherbird_session_generate_prekey': (Pointer<NativeType> out) => WebEngine
      .current
      .callInt('_cbw_cipherbird_session_generate_prekey', [out.address.toJS]),
  'cipherbird_session_initiate':
      (
        Pointer<NativeType> responderPrekeyPublic,
        int pkLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_session_initiate', [
        responderPrekeyPublic.address.toJS,
        pkLen.toJS,
        out.address.toJS,
      ]),
};
