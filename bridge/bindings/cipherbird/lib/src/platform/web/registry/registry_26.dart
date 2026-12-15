part of '../web_platform.dart';

final Map<String, Function> _registry26 = {
  'cipherbird_ml_dsa_verify':
      (
        Pointer<NativeType> msg,
        int msgLen,
        Pointer<NativeType> sig,
        int sigLen,
        Pointer<NativeType> publicKey,
        int pkLen,
        int level,
      ) => WebEngine.current.callInt('_cbw_cipherbird_ml_dsa_verify', [
        msg.address.toJS,
        msgLen.toJS,
        sig.address.toJS,
        sigLen.toJS,
        publicKey.address.toJS,
        pkLen.toJS,
        level.toJS,
      ]),
  'cipherbird_hybrid_sig_keygen': (Pointer<NativeType> out) => WebEngine.current
      .callInt('_cbw_cipherbird_hybrid_sig_keygen', [out.address.toJS]),
  'cipherbird_hybrid_sig_sign':
      (
        Pointer<NativeType> msg,
        int msgLen,
        Pointer<NativeType> secretKey,
        int skLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_hybrid_sig_sign', [
        msg.address.toJS,
        msgLen.toJS,
        secretKey.address.toJS,
        skLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_hybrid_sig_verify':
      (
        Pointer<NativeType> msg,
        int msgLen,
        Pointer<NativeType> sig,
        int sigLen,
        Pointer<NativeType> publicKey,
        int pkLen,
      ) => WebEngine.current.callInt('_cbw_cipherbird_hybrid_sig_verify', [
        msg.address.toJS,
        msgLen.toJS,
        sig.address.toJS,
        sigLen.toJS,
        publicKey.address.toJS,
        pkLen.toJS,
      ]),
  'cipherbird_slh_dsa_keygen':
      (int level, int hashFamily, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_slh_dsa_keygen', [
            level.toJS,
            hashFamily.toJS,
            out.address.toJS,
          ]),
  'cipherbird_slh_dsa_sign':
      (
        Pointer<NativeType> msg,
        int msgLen,
        Pointer<NativeType> secretKey,
        int skLen,
        int level,
        int hashFamily,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_slh_dsa_sign', [
        msg.address.toJS,
        msgLen.toJS,
        secretKey.address.toJS,
        skLen.toJS,
        level.toJS,
        hashFamily.toJS,
        out.address.toJS,
      ]),
};
