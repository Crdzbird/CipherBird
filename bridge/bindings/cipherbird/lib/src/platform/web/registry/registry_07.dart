part of '../web_platform.dart';

final Map<String, Function> _registry07 = {
  'cipherbird_token_peek_format':
      (
        Pointer<NativeType> token,
        int tokenLen,
        Pointer<NativeType> out,
        int outCap,
      ) => WebEngine.current.callInt('_cbw_cipherbird_token_peek_format', [
        token.address.toJS,
        tokenLen.toJS,
        out.address.toJS,
        outCap.toJS,
      ]),
  'cipherbird_token_peek_footer':
      (
        Pointer<NativeType> token,
        int tokenLen,
        Pointer<NativeType> out,
        int outCap,
        Pointer<NativeType> outLen,
      ) => WebEngine.current.callInt('_cbw_cipherbird_token_peek_footer', [
        token.address.toJS,
        tokenLen.toJS,
        out.address.toJS,
        outCap.toJS,
        outLen.address.toJS,
      ]),
  'cipherbird_committing_encrypt':
      (
        Pointer<NativeType> plaintext,
        int ptLen,
        Pointer<NativeType> key,
        int keyLen,
        Pointer<NativeType> aad,
        int aadLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_committing_encrypt',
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
  'cipherbird_committing_decrypt':
      (
        Pointer<NativeType> ciphertext,
        int ctLen,
        Pointer<NativeType> key,
        int keyLen,
        Pointer<NativeType> aad,
        int aadLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_committing_decrypt',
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
};
