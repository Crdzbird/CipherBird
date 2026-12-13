part of '../web_platform.dart';

final Map<String, Function> _registry46 = {
  'cipherbird_stego_extract_keyed_bytes':
      (
        Pointer<NativeType> stego,
        int stegoLen,
        int format,
        Pointer<NativeType> key,
        int keyLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_stego_extract_keyed_bytes',
        [
          stego.address.toJS,
          stegoLen.toJS,
          format.toJS,
          key.address.toJS,
          keyLen.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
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
};
