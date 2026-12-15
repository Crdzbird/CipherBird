part of '../web_platform.dart';

final Map<String, Function> _registry25 = {
  'cipherbird_session_handshake':
      (Pointer<NativeType> h, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_session_handshake', [
            h.address.toJS,
            out.address.toJS,
          ]),
  'cipherbird_session_accept':
      (
        Pointer<NativeType> handshake,
        int hsLen,
        Pointer<NativeType> prekeyPublic,
        int pkLen,
        Pointer<NativeType> prekeySecret,
        int skLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_session_accept', [
        handshake.address.toJS,
        hsLen.toJS,
        prekeyPublic.address.toJS,
        pkLen.toJS,
        prekeySecret.address.toJS,
        skLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_session_encrypt':
      (
        Pointer<NativeType> h,
        Pointer<NativeType> pt,
        int ptLen,
        Pointer<NativeType> aad,
        int aadLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_session_encrypt', [
        h.address.toJS,
        pt.address.toJS,
        ptLen.toJS,
        aad.address.toJS,
        aadLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_session_decrypt':
      (
        Pointer<NativeType> h,
        Pointer<NativeType> msg,
        int msgLen,
        Pointer<NativeType> aad,
        int aadLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_session_decrypt', [
        h.address.toJS,
        msg.address.toJS,
        msgLen.toJS,
        aad.address.toJS,
        aadLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_session_free': (Pointer<NativeType> h) => WebEngine.current
      .callVoid('_cbw_cipherbird_session_free', [h.address.toJS]),
  'cipherbird_ml_dsa_keygen': (int level, Pointer<NativeType> out) => WebEngine
      .current
      .callInt('_cbw_cipherbird_ml_dsa_keygen', [level.toJS, out.address.toJS]),
  'cipherbird_ml_dsa_sign':
      (
        Pointer<NativeType> msg,
        int msgLen,
        Pointer<NativeType> secretKey,
        int skLen,
        int level,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_ml_dsa_sign', [
        msg.address.toJS,
        msgLen.toJS,
        secretKey.address.toJS,
        skLen.toJS,
        level.toJS,
        out.address.toJS,
      ]),
};
