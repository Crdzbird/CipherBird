part of '../web_platform.dart';

final Map<String, Function> _registry32 = {
  'cipherbird_bbs_keygen':
      (
        Pointer<NativeType> keyMaterial,
        int kmLen,
        Pointer<NativeType> keyInfo,
        int kiLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_bbs_keygen', [
        keyMaterial.address.toJS,
        kmLen.toJS,
        keyInfo.address.toJS,
        kiLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_bbs_sk_to_pk':
      (Pointer<NativeType> sk, int skLen, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_bbs_sk_to_pk', [
            sk.address.toJS,
            skLen.toJS,
            out.address.toJS,
          ]),
  'cipherbird_bbs_sign':
      (
        Pointer<NativeType> sk,
        int skLen,
        Pointer<NativeType> pk,
        int pkLen,
        Pointer<NativeType> header,
        int headerLen,
        Pointer<NativeType> msgs,
        Pointer<NativeType> msgLens,
        int msgCount,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_bbs_sign', [
        sk.address.toJS,
        skLen.toJS,
        pk.address.toJS,
        pkLen.toJS,
        header.address.toJS,
        headerLen.toJS,
        msgs.address.toJS,
        msgLens.address.toJS,
        msgCount.toJS,
        out.address.toJS,
      ]),
  'cipherbird_bbs_verify':
      (
        Pointer<NativeType> pk,
        int pkLen,
        Pointer<NativeType> signature,
        int sigLen,
        Pointer<NativeType> header,
        int headerLen,
        Pointer<NativeType> msgs,
        Pointer<NativeType> msgLens,
        int msgCount,
      ) => WebEngine.current.callInt('_cbw_cipherbird_bbs_verify', [
        pk.address.toJS,
        pkLen.toJS,
        signature.address.toJS,
        sigLen.toJS,
        header.address.toJS,
        headerLen.toJS,
        msgs.address.toJS,
        msgLens.address.toJS,
        msgCount.toJS,
      ]),
};
