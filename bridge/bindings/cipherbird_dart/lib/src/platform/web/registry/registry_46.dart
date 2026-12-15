part of '../web_platform.dart';

final Map<String, Function> _registry46 = {
  'cipherbird_stego_inspect_bytes':
      (
        Pointer<NativeType> media,
        int mediaLen,
        int format,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_stego_inspect_bytes', [
        media.address.toJS,
        mediaLen.toJS,
        format.toJS,
        out.address.toJS,
      ]),
  'cipherbird_stego_content_digest_bytes':
      (Pointer<NativeType> media, int mediaLen, Pointer<NativeType> out) =>
          WebEngine.current.callInt(
            '_cbw_cipherbird_stego_content_digest_bytes',
            [media.address.toJS, mediaLen.toJS, out.address.toJS],
          ),
  'cipherbird_stego_detect_hidden_bytes':
      (
        Pointer<NativeType> media,
        int mediaLen,
        int format,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt(
        '_cbw_cipherbird_stego_detect_hidden_bytes',
        [media.address.toJS, mediaLen.toJS, format.toJS, out.address.toJS],
      ),
  'cipherbird_health_report_free': (Pointer<NativeType> r) => WebEngine.current
      .callVoid('_cbw_cipherbird_health_report_free', [r.address.toJS]),
  'cipherbird_entropy_assess_file_health':
      (Pointer<NativeType> path, int maxBytes, Pointer<NativeType> out) =>
          WebEngine.current.callInt(
            '_cbw_cipherbird_entropy_assess_file_health',
            [path.address.toJS, maxBytes.toJS, out.address.toJS],
          ),
  'cipherbird_health_report2_free': (Pointer<NativeType> r) => WebEngine.current
      .callVoid('_cbw_cipherbird_health_report2_free', [r.address.toJS]),
  'cipherbird_entropy_assess_file_health_v2':
      (
        Pointer<NativeType> path,
        int maxBytes,
        double floorBitsPerByte,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt(
        '_cbw_cipherbird_entropy_assess_file_health_v2',
        [
          path.address.toJS,
          maxBytes.toJS,
          floorBitsPerByte.toJS,
          out.address.toJS,
        ],
      ),
  'cipherbird_entropy_assess_health_bytes':
      (
        Pointer<NativeType> media,
        int mediaLen,
        int maxBytes,
        double floorBitsPerByte,
        Pointer<NativeType> out,
      ) => WebEngine.current
          .callInt('_cbw_cipherbird_entropy_assess_health_bytes', [
            media.address.toJS,
            mediaLen.toJS,
            maxBytes.toJS,
            floorBitsPerByte.toJS,
            out.address.toJS,
          ]),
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
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_live_entropy_new', [
        minBitsPerByte.toJS,
        requireRct.toJS,
        minCreditedBits.toJS,
        out.address.toJS,
      ]),
};
