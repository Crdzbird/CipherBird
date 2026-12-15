part of '../web_platform.dart';

final Map<String, Function> _registry31 = {
  'cipherbird_hpke_open':
      (
        Pointer<NativeType> h,
        Pointer<NativeType> aad,
        int aadLen,
        Pointer<NativeType> ct,
        int ctLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_hpke_open', [
        h.address.toJS,
        aad.address.toJS,
        aadLen.toJS,
        ct.address.toJS,
        ctLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_hpke_export':
      (
        Pointer<NativeType> h,
        Pointer<NativeType> exporterContext,
        int ctxLen,
        int length,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_hpke_export', [
        h.address.toJS,
        exporterContext.address.toJS,
        ctxLen.toJS,
        length.toJS,
        out.address.toJS,
      ]),
  'cipherbird_hpke_context_free': (Pointer<NativeType> h) => WebEngine.current
      .callVoid('_cbw_cipherbird_hpke_context_free', [h.address.toJS]),
  'cipherbird_ecvrf_keygen': (Pointer<NativeType> out) => WebEngine.current
      .callInt('_cbw_cipherbird_ecvrf_keygen', [out.address.toJS]),
  'cipherbird_ecvrf_public_key':
      (Pointer<NativeType> sk, int skLen, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_ecvrf_public_key', [
            sk.address.toJS,
            skLen.toJS,
            out.address.toJS,
          ]),
  'cipherbird_ecvrf_prove':
      (
        Pointer<NativeType> sk,
        int skLen,
        Pointer<NativeType> alpha,
        int alphaLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_ecvrf_prove', [
        sk.address.toJS,
        skLen.toJS,
        alpha.address.toJS,
        alphaLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_ecvrf_proof_to_hash':
      (Pointer<NativeType> pi, int piLen, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_ecvrf_proof_to_hash', [
            pi.address.toJS,
            piLen.toJS,
            out.address.toJS,
          ]),
  'cipherbird_ecvrf_verify':
      (
        Pointer<NativeType> pk,
        int pkLen,
        Pointer<NativeType> alpha,
        int alphaLen,
        Pointer<NativeType> pi,
        int piLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_ecvrf_verify', [
        pk.address.toJS,
        pkLen.toJS,
        alpha.address.toJS,
        alphaLen.toJS,
        pi.address.toJS,
        piLen.toJS,
        out.address.toJS,
      ]),
};
