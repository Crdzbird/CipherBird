part of '../web_platform.dart';

final Map<String, Function> _registry47 = {
  'cipherbird_live_entropy_feed':
      (
        Pointer<NativeType> h,
        Pointer<NativeType> data,
        int len,
        int sourceId,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_live_entropy_feed', [
        h.address.toJS,
        data.address.toJS,
        len.toJS,
        sourceId.toJS,
        out.address.toJS,
      ]),
  'cipherbird_live_entropy_generate':
      (Pointer<NativeType> h, int numBytes, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_live_entropy_generate', [
            h.address.toJS,
            numBytes.toJS,
            out.address.toJS,
          ]),
  'cipherbird_live_entropy_status':
      (Pointer<NativeType> h, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_live_entropy_status', [
            h.address.toJS,
            out.address.toJS,
          ]),
  'cipherbird_live_entropy_free': (Pointer<NativeType> h) => WebEngine.current
      .callVoid('_cbw_cipherbird_live_entropy_free', [h.address.toJS]),
  'cipherbird_image_factor_seal':
      (
        Pointer<NativeType> oprfSecretSeed,
        int seedLen,
        Pointer<NativeType> referenceImagePath,
        Pointer<NativeType> plaintext,
        int ptLen,
        Pointer<NativeType> aad,
        int aadLen,
        Pointer<NativeType> coverPath,
        Pointer<NativeType> outputPath,
      ) => WebEngine.current.callInt('_cbw_cipherbird_image_factor_seal', [
        oprfSecretSeed.address.toJS,
        seedLen.toJS,
        referenceImagePath.address.toJS,
        plaintext.address.toJS,
        ptLen.toJS,
        aad.address.toJS,
        aadLen.toJS,
        coverPath.address.toJS,
        outputPath.address.toJS,
      ]),
  'cipherbird_image_factor_open':
      (
        Pointer<NativeType> oprfSecretSeed,
        int seedLen,
        Pointer<NativeType> referenceImagePath,
        Pointer<NativeType> aad,
        int aadLen,
        Pointer<NativeType> stegoPath,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_image_factor_open', [
        oprfSecretSeed.address.toJS,
        seedLen.toJS,
        referenceImagePath.address.toJS,
        aad.address.toJS,
        aadLen.toJS,
        stegoPath.address.toJS,
        out.address.toJS,
      ]),
};
