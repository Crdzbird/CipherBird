part of '../web_platform.dart';

final Map<String, Function> _registry16 = {
  'cipherbird_stream_enc_free': (Pointer<NativeType> h) => WebEngine.current
      .callVoid('_cbw_cipherbird_stream_enc_free', [h.address.toJS]),
  'cipherbird_stream_dec_create':
      (Pointer<NativeType> key, Pointer<NativeType> header) => Pointer<Void>._(
        WebEngine.current.callInt('_cbw_cipherbird_stream_dec_create', [
          key.address.toJS,
          header.address.toJS,
        ]),
      ),
  'cipherbird_stream_dec_pull':
      (
        Pointer<NativeType> h,
        Pointer<NativeType> ciphertext,
        int ctLen,
        Pointer<NativeType> outTag,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_stream_dec_pull',
        [
          h.address.toJS,
          ciphertext.address.toJS,
          ctLen.toJS,
          outTag.address.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_stream_dec_free': (Pointer<NativeType> h) => WebEngine.current
      .callVoid('_cbw_cipherbird_stream_dec_free', [h.address.toJS]),
  'cipherbird_ed25519_keygen': () => WebEngine.current.callStruct(
    '_cbw_cipherbird_ed25519_keygen',
    [],
    CipherBirdKeyPair.size,
    CipherBirdKeyPair._new,
  ),
  'cipherbird_ed25519_keygen_from_seed':
      (Pointer<NativeType> seed, int seedLen) => WebEngine.current.callStruct(
        '_cbw_cipherbird_ed25519_keygen_from_seed',
        [seed.address.toJS, seedLen.toJS],
        CipherBirdKeyPair.size,
        CipherBirdKeyPair._new,
      ),
  'cipherbird_ed25519_sign':
      (
        Pointer<NativeType> msg,
        int msgLen,
        Pointer<NativeType> secretKey,
        int skLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_ed25519_sign',
        [msg.address.toJS, msgLen.toJS, secretKey.address.toJS, skLen.toJS],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_ed25519_verify':
      (
        Pointer<NativeType> msg,
        int msgLen,
        Pointer<NativeType> sig,
        int sigLen,
        Pointer<NativeType> publicKey,
        int pkLen,
      ) => WebEngine.current.callInt('_cbw_cipherbird_ed25519_verify', [
        msg.address.toJS,
        msgLen.toJS,
        sig.address.toJS,
        sigLen.toJS,
        publicKey.address.toJS,
        pkLen.toJS,
      ]),
  'cipherbird_x25519_keygen': () => WebEngine.current.callStruct(
    '_cbw_cipherbird_x25519_keygen',
    [],
    CipherBirdKeyPair.size,
    CipherBirdKeyPair._new,
  ),
};
