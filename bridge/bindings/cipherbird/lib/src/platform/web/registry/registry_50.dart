part of '../web_platform.dart';

final Map<String, Function> _registry50 = {
  'cipherbird_entropy_assess_health_bytes':
      (
        Pointer<NativeType> media,
        int mediaLen,
        int maxBytes,
        double floorBitsPerByte,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_entropy_assess_health_bytes',
        [
          media.address.toJS,
          mediaLen.toJS,
          maxBytes.toJS,
          floorBitsPerByte.toJS,
        ],
        CipherBirdHealthReport2.size,
        CipherBirdHealthReport2._new,
      ),
  'cipherbird_live_feed_report_free': (Pointer<NativeType> r) => WebEngine
      .current
      .callVoid('_cbw_cipherbird_live_feed_report_free', [r.address.toJS]),
  'cipherbird_live_status_free': (Pointer<NativeType> r) => WebEngine.current
      .callVoid('_cbw_cipherbird_live_status_free', [r.address.toJS]),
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
};
