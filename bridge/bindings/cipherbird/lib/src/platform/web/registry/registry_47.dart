part of '../web_platform.dart';

final Map<String, Function> _registry47 = {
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
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_physical_seal_bytes',
        [
          keyMedia.address.toJS,
          mediaLen.toJS,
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
  'cipherbird_physical_open_bytes':
      (
        Pointer<NativeType> keyMedia,
        int mediaLen,
        Pointer<NativeType> aad,
        int aadLen,
        Pointer<NativeType> stego,
        int stegoLen,
        int stegoFormat,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_physical_open_bytes',
        [
          keyMedia.address.toJS,
          mediaLen.toJS,
          aad.address.toJS,
          aadLen.toJS,
          stego.address.toJS,
          stegoLen.toJS,
          stegoFormat.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_fec_encode': (Pointer<NativeType> data, int len, int scheme) =>
      WebEngine.current.callStruct(
        '_cbw_cipherbird_fec_encode',
        [data.address.toJS, len.toJS, scheme.toJS],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_fec_decode':
      (Pointer<NativeType> data, int len, int scheme, int originalLen) =>
          WebEngine.current.callStruct(
            '_cbw_cipherbird_fec_decode',
            [data.address.toJS, len.toJS, scheme.toJS, originalLen.toJS],
            CipherBirdBufferResult.size,
            CipherBirdBufferResult._new,
          ),
  'cipherbird_file_inspection_free': (Pointer<NativeType> r) => WebEngine
      .current
      .callVoid('_cbw_cipherbird_file_inspection_free', [r.address.toJS]),
  'cipherbird_hidden_data_report_free': (Pointer<NativeType> r) => WebEngine
      .current
      .callVoid('_cbw_cipherbird_hidden_data_report_free', [r.address.toJS]),
  'cipherbird_stego_inspect': (Pointer<NativeType> path) =>
      WebEngine.current.callStruct(
        '_cbw_cipherbird_stego_inspect',
        [path.address.toJS],
        CipherBirdFileInspection.size,
        CipherBirdFileInspection._new,
      ),
  'cipherbird_stego_content_digest': (Pointer<NativeType> path) =>
      WebEngine.current.callStruct(
        '_cbw_cipherbird_stego_content_digest',
        [path.address.toJS],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
};
