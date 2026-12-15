part of '../web_platform.dart';

final Map<String, Function> _registry10 = {
  'cipherbird_suite_seal_with_file':
      (
        Pointer<NativeType> pt,
        int ptLen,
        Pointer<NativeType> path,
        Pointer<NativeType> aad,
        int aadLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_suite_seal_with_file', [
        pt.address.toJS,
        ptLen.toJS,
        path.address.toJS,
        aad.address.toJS,
        aadLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_suite_open_with_file':
      (
        Pointer<NativeType> envelope,
        int envLen,
        Pointer<NativeType> path,
        Pointer<NativeType> aad,
        int aadLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_suite_open_with_file', [
        envelope.address.toJS,
        envLen.toJS,
        path.address.toJS,
        aad.address.toJS,
        aadLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_suite_seal_with_media':
      (
        Pointer<NativeType> pt,
        int ptLen,
        Pointer<NativeType> keyMedia,
        int mediaLen,
        Pointer<NativeType> aad,
        int aadLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_suite_seal_with_media', [
        pt.address.toJS,
        ptLen.toJS,
        keyMedia.address.toJS,
        mediaLen.toJS,
        aad.address.toJS,
        aadLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_suite_open_with_media':
      (
        Pointer<NativeType> envelope,
        int envLen,
        Pointer<NativeType> keyMedia,
        int mediaLen,
        Pointer<NativeType> aad,
        int aadLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_suite_open_with_media', [
        envelope.address.toJS,
        envLen.toJS,
        keyMedia.address.toJS,
        mediaLen.toJS,
        aad.address.toJS,
        aadLen.toJS,
        out.address.toJS,
      ]),
};
