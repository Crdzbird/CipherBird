part of '../web_platform.dart';

final Map<String, Function> _registry47 = {
  'cipherbird_entropy_assess_file_health':
      (Pointer<NativeType> path, int maxBytes) => WebEngine.current.callStruct(
        '_cbw_cipherbird_entropy_assess_file_health',
        [path.address.toJS, maxBytes.toJS],
        CipherBirdHealthReport.size,
        CipherBirdHealthReport._new,
      ),
  'cipherbird_entropy_assess_file_health_v2':
      (Pointer<NativeType> path, int maxBytes, double floorBitsPerByte) =>
          WebEngine.current.callStruct(
            '_cbw_cipherbird_entropy_assess_file_health_v2',
            [path.address.toJS, maxBytes.toJS, floorBitsPerByte.toJS],
            CipherBirdHealthReport2.size,
            CipherBirdHealthReport2._new,
          ),
  'cipherbird_live_entropy_new':
      (
        double minBitsPerByte,
        int requireRct,
        double minCreditedBits,
        Pointer<NativeType> outError,
      ) => Pointer<Void>._(
        WebEngine.current.callInt('_cbw_cipherbird_live_entropy_new', [
          minBitsPerByte.toJS,
          requireRct.toJS,
          minCreditedBits.toJS,
          outError.address.toJS,
        ]),
      ),
  'cipherbird_live_entropy_feed':
      (
        Pointer<NativeType> h,
        Pointer<NativeType> data,
        int len,
        int sourceId,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_live_entropy_feed',
        [h.address.toJS, data.address.toJS, len.toJS, sourceId.toJS],
        CipherBirdLiveFeedReport.size,
        CipherBirdLiveFeedReport._new,
      ),
  'cipherbird_live_entropy_generate': (Pointer<NativeType> h, int numBytes) =>
      WebEngine.current.callStruct(
        '_cbw_cipherbird_live_entropy_generate',
        [h.address.toJS, numBytes.toJS],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_live_entropy_status': (Pointer<NativeType> h) =>
      WebEngine.current.callStruct(
        '_cbw_cipherbird_live_entropy_status',
        [h.address.toJS],
        CipherBirdLiveStatus.size,
        CipherBirdLiveStatus._new,
      ),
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
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_image_factor_seal',
        [
          oprfSecretSeed.address.toJS,
          seedLen.toJS,
          referenceImagePath.address.toJS,
          plaintext.address.toJS,
          ptLen.toJS,
          aad.address.toJS,
          aadLen.toJS,
          coverPath.address.toJS,
          outputPath.address.toJS,
        ],
        CipherBirdResult.size,
        CipherBirdResult._new,
      ),
};
