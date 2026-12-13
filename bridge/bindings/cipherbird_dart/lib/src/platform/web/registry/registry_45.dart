part of '../web_platform.dart';

final Map<String, Function> _registry45 = {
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
  'cipherbird_stego_detect_hidden': (Pointer<NativeType> path) =>
      WebEngine.current.callStruct(
        '_cbw_cipherbird_stego_detect_hidden',
        [path.address.toJS],
        CipherBirdHiddenDataReport.size,
        CipherBirdHiddenDataReport._new,
      ),
  'cipherbird_stego_embed_bytes':
      (
        Pointer<NativeType> cover,
        int coverLen,
        int format,
        Pointer<NativeType> payload,
        int payloadLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_stego_embed_bytes',
        [
          cover.address.toJS,
          coverLen.toJS,
          format.toJS,
          payload.address.toJS,
          payloadLen.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_stego_extract_bytes':
      (Pointer<NativeType> stego, int stegoLen, int format) =>
          WebEngine.current.callStruct(
            '_cbw_cipherbird_stego_extract_bytes',
            [stego.address.toJS, stegoLen.toJS, format.toJS],
            CipherBirdBufferResult.size,
            CipherBirdBufferResult._new,
          ),
  'cipherbird_stego_capacity_bytes':
      (Pointer<NativeType> cover, int coverLen, int format) =>
          WebEngine.current.callInt('_cbw_cipherbird_stego_capacity_bytes', [
            cover.address.toJS,
            coverLen.toJS,
            format.toJS,
          ]),
  'cipherbird_stego_embed_keyed_bytes':
      (
        Pointer<NativeType> cover,
        int coverLen,
        int format,
        Pointer<NativeType> payload,
        int payloadLen,
        Pointer<NativeType> key,
        int keyLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_stego_embed_keyed_bytes',
        [
          cover.address.toJS,
          coverLen.toJS,
          format.toJS,
          payload.address.toJS,
          payloadLen.toJS,
          key.address.toJS,
          keyLen.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
};
