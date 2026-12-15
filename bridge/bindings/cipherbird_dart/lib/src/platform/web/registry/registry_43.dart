part of '../web_platform.dart';

final Map<String, Function> _registry43 = {
  'cipherbird_physical_seal':
      (
        Pointer<NativeType> keyMediaPath,
        Pointer<NativeType> plaintext,
        int ptLen,
        Pointer<NativeType> aad,
        int aadLen,
        Pointer<NativeType> coverPath,
        Pointer<NativeType> outputPath,
      ) => WebEngine.current.callInt('_cbw_cipherbird_physical_seal', [
        keyMediaPath.address.toJS,
        plaintext.address.toJS,
        ptLen.toJS,
        aad.address.toJS,
        aadLen.toJS,
        coverPath.address.toJS,
        outputPath.address.toJS,
      ]),
  'cipherbird_physical_open':
      (
        Pointer<NativeType> keyMediaPath,
        Pointer<NativeType> aad,
        int aadLen,
        Pointer<NativeType> stegoPath,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_physical_open', [
        keyMediaPath.address.toJS,
        aad.address.toJS,
        aadLen.toJS,
        stegoPath.address.toJS,
        out.address.toJS,
      ]),
  'cipherbird_physical_seal_bytes':
      (
        Pointer<NativeType> keyMedia,
        int mediaLen,
        Pointer<NativeType> plaintext,
        int ptLen,
        Pointer<NativeType> aad,
        int aadLen,
        Pointer<NativeType> cover,
        int coverLen,
        int coverFormat,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_physical_seal_bytes', [
        keyMedia.address.toJS,
        mediaLen.toJS,
        plaintext.address.toJS,
        ptLen.toJS,
        aad.address.toJS,
        aadLen.toJS,
        cover.address.toJS,
        coverLen.toJS,
        coverFormat.toJS,
        out.address.toJS,
      ]),
  'cipherbird_physical_open_bytes':
      (
        Pointer<NativeType> keyMedia,
        int mediaLen,
        Pointer<NativeType> aad,
        int aadLen,
        Pointer<NativeType> stego,
        int stegoLen,
        int stegoFormat,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_physical_open_bytes', [
        keyMedia.address.toJS,
        mediaLen.toJS,
        aad.address.toJS,
        aadLen.toJS,
        stego.address.toJS,
        stegoLen.toJS,
        stegoFormat.toJS,
        out.address.toJS,
      ]),
  'cipherbird_fec_encode':
      (
        Pointer<NativeType> data,
        int len,
        int scheme,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_fec_encode', [
        data.address.toJS,
        len.toJS,
        scheme.toJS,
        out.address.toJS,
      ]),
};
