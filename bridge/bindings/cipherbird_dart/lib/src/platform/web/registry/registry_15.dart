part of '../web_platform.dart';

final Map<String, Function> _registry15 = {
  'cipherbird_sealed_opener_pull':
      (
        Pointer<NativeType> h,
        Pointer<NativeType> ct,
        int ctLen,
        Pointer<NativeType> outFinal,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_sealed_opener_pull',
        [h.address.toJS, ct.address.toJS, ctLen.toJS, outFinal.address.toJS],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_sealed_opener_finalize':
      (Pointer<NativeType> h, Pointer<NativeType> trailer, int trailerLen) =>
          WebEngine.current.callStruct(
            '_cbw_cipherbird_sealed_opener_finalize',
            [h.address.toJS, trailer.address.toJS, trailerLen.toJS],
            CipherBirdBufferResult.size,
            CipherBirdBufferResult._new,
          ),
  'cipherbird_sealed_opener_free': (Pointer<NativeType> h) => WebEngine.current
      .callVoid('_cbw_cipherbird_sealed_opener_free', [h.address.toJS]),
  'cipherbird_aes256gcm_encrypt':
      (
        Pointer<NativeType> plaintext,
        int ptLen,
        Pointer<NativeType> key,
        int keyLen,
        Pointer<NativeType> aad,
        int aadLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_aes256gcm_encrypt',
        [
          plaintext.address.toJS,
          ptLen.toJS,
          key.address.toJS,
          keyLen.toJS,
          aad.address.toJS,
          aadLen.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_aes256gcm_decrypt':
      (
        Pointer<NativeType> ciphertext,
        int ctLen,
        Pointer<NativeType> key,
        int keyLen,
        Pointer<NativeType> aad,
        int aadLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_aes256gcm_decrypt',
        [
          ciphertext.address.toJS,
          ctLen.toJS,
          key.address.toJS,
          keyLen.toJS,
          aad.address.toJS,
          aadLen.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_aes256gcm_available': () =>
      WebEngine.current.callInt('_cbw_cipherbird_aes256gcm_available', []),
  'cipherbird_stream_enc_create': (Pointer<NativeType> key) => Pointer<Void>._(
    WebEngine.current.callInt('_cbw_cipherbird_stream_enc_create', [
      key.address.toJS,
    ]),
  ),
  'cipherbird_stream_enc_header': (Pointer<NativeType> h) =>
      WebEngine.current.callStruct(
        '_cbw_cipherbird_stream_enc_header',
        [h.address.toJS],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_stream_enc_push':
      (
        Pointer<NativeType> h,
        Pointer<NativeType> plaintext,
        int ptLen,
        int tag,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_stream_enc_push',
        [h.address.toJS, plaintext.address.toJS, ptLen.toJS, tag.toJS],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
};
