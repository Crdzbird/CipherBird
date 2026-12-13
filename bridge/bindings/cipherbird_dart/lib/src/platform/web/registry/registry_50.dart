part of '../web_platform.dart';

final Map<String, Function> _registry50 = {
  'cipherbird_image_factor_open':
      (
        Pointer<NativeType> oprfSecretSeed,
        int seedLen,
        Pointer<NativeType> referenceImagePath,
        Pointer<NativeType> aad,
        int aadLen,
        Pointer<NativeType> stegoPath,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_image_factor_open',
        [
          oprfSecretSeed.address.toJS,
          seedLen.toJS,
          referenceImagePath.address.toJS,
          aad.address.toJS,
          aadLen.toJS,
          stegoPath.address.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_image_factor_seal_bytes':
      (
        Pointer<NativeType> oprfSecretSeed,
        int seedLen,
        Pointer<NativeType> referenceImage,
        int imageLen,
        Pointer<NativeType> plaintext,
        int ptLen,
        Pointer<NativeType> aad,
        int aadLen,
        Pointer<NativeType> cover,
        int coverLen,
        int coverFormat,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_image_factor_seal_bytes',
        [
          oprfSecretSeed.address.toJS,
          seedLen.toJS,
          referenceImage.address.toJS,
          imageLen.toJS,
          plaintext.address.toJS,
          ptLen.toJS,
          aad.address.toJS,
          aadLen.toJS,
          cover.address.toJS,
          coverLen.toJS,
          coverFormat.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_image_factor_open_bytes':
      (
        Pointer<NativeType> oprfSecretSeed,
        int seedLen,
        Pointer<NativeType> referenceImage,
        int imageLen,
        Pointer<NativeType> aad,
        int aadLen,
        Pointer<NativeType> stego,
        int stegoLen,
        int stegoFormat,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_image_factor_open_bytes',
        [
          oprfSecretSeed.address.toJS,
          seedLen.toJS,
          referenceImage.address.toJS,
          imageLen.toJS,
          aad.address.toJS,
          aadLen.toJS,
          stego.address.toJS,
          stegoLen.toJS,
          stegoFormat.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
};
