part of '../web_platform.dart';

final Map<String, Function> _registry49 = {
  'cipherbird_stego_embed_encrypted_bytes':
      (
        Pointer<NativeType> cover,
        int coverLen,
        int format,
        Pointer<NativeType> plaintext,
        int ptLen,
        Pointer<NativeType> masterKey,
        int keyLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_stego_embed_encrypted_bytes',
        [
          cover.address.toJS,
          coverLen.toJS,
          format.toJS,
          plaintext.address.toJS,
          ptLen.toJS,
          masterKey.address.toJS,
          keyLen.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_stego_extract_decrypt_bytes':
      (
        Pointer<NativeType> stego,
        int stegoLen,
        int format,
        Pointer<NativeType> masterKey,
        int keyLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_stego_extract_decrypt_bytes',
        [
          stego.address.toJS,
          stegoLen.toJS,
          format.toJS,
          masterKey.address.toJS,
          keyLen.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_stego_inspect_bytes':
      (Pointer<NativeType> media, int mediaLen, int format) =>
          WebEngine.current.callStruct(
            '_cbw_cipherbird_stego_inspect_bytes',
            [media.address.toJS, mediaLen.toJS, format.toJS],
            CipherBirdFileInspection.size,
            CipherBirdFileInspection._new,
          ),
  'cipherbird_stego_content_digest_bytes':
      (Pointer<NativeType> media, int mediaLen) => WebEngine.current.callStruct(
        '_cbw_cipherbird_stego_content_digest_bytes',
        [media.address.toJS, mediaLen.toJS],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_stego_detect_hidden_bytes':
      (Pointer<NativeType> media, int mediaLen, int format) =>
          WebEngine.current.callStruct(
            '_cbw_cipherbird_stego_detect_hidden_bytes',
            [media.address.toJS, mediaLen.toJS, format.toJS],
            CipherBirdHiddenDataReport.size,
            CipherBirdHiddenDataReport._new,
          ),
  'cipherbird_health_report_free': (Pointer<NativeType> r) => WebEngine.current
      .callVoid('_cbw_cipherbird_health_report_free', [r.address.toJS]),
  'cipherbird_entropy_assess_file_health':
      (Pointer<NativeType> path, int maxBytes) => WebEngine.current.callStruct(
        '_cbw_cipherbird_entropy_assess_file_health',
        [path.address.toJS, maxBytes.toJS],
        CipherBirdHealthReport.size,
        CipherBirdHealthReport._new,
      ),
  'cipherbird_health_report2_free': (Pointer<NativeType> r) => WebEngine.current
      .callVoid('_cbw_cipherbird_health_report2_free', [r.address.toJS]),
  'cipherbird_entropy_assess_file_health_v2':
      (Pointer<NativeType> path, int maxBytes, double floorBitsPerByte) =>
          WebEngine.current.callStruct(
            '_cbw_cipherbird_entropy_assess_file_health_v2',
            [path.address.toJS, maxBytes.toJS, floorBitsPerByte.toJS],
            CipherBirdHealthReport2.size,
            CipherBirdHealthReport2._new,
          ),
};
