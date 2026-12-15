part of '../web_platform.dart';

final Map<String, Function> _registry15 = {
  'cipherbird_aes256gcm_decrypt':
      (
        Pointer<NativeType> ciphertext,
        int ctLen,
        Pointer<NativeType> key,
        int keyLen,
        Pointer<NativeType> aad,
        int aadLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_aes256gcm_decrypt', [
        ciphertext.address.toJS,
        ctLen.toJS,
        key.address.toJS,
        keyLen.toJS,
        aad.address.toJS,
        aadLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_aes256gcm_available': () =>
      WebEngine.current.callInt('_cbw_cipherbird_aes256gcm_available', []),
  'cipherbird_stream_enc_create':
      (Pointer<NativeType> key, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_stream_enc_create', [
            key.address.toJS,
            out.address.toJS,
          ]),
  'cipherbird_stream_enc_header':
      (Pointer<NativeType> h, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_stream_enc_header', [
            h.address.toJS,
            out.address.toJS,
          ]),
  'cipherbird_stream_enc_push':
      (
        Pointer<NativeType> h,
        Pointer<NativeType> plaintext,
        int ptLen,
        int tag,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_stream_enc_push', [
        h.address.toJS,
        plaintext.address.toJS,
        ptLen.toJS,
        tag.toJS,
        out.address.toJS,
      ]),
  'cipherbird_stream_enc_free': (Pointer<NativeType> h) => WebEngine.current
      .callVoid('_cbw_cipherbird_stream_enc_free', [h.address.toJS]),
  'cipherbird_stream_dec_create':
      (
        Pointer<NativeType> key,
        Pointer<NativeType> header,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_stream_dec_create', [
        key.address.toJS,
        header.address.toJS,
        out.address.toJS,
      ]),
  'cipherbird_stream_dec_pull':
      (
        Pointer<NativeType> h,
        Pointer<NativeType> ciphertext,
        int ctLen,
        Pointer<NativeType> outTag,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_stream_dec_pull', [
        h.address.toJS,
        ciphertext.address.toJS,
        ctLen.toJS,
        outTag.address.toJS,
        out.address.toJS,
      ]),
  'cipherbird_stream_dec_free': (Pointer<NativeType> h) => WebEngine.current
      .callVoid('_cbw_cipherbird_stream_dec_free', [h.address.toJS]),
  'cipherbird_ed25519_keygen': (Pointer<NativeType> out) => WebEngine.current
      .callInt('_cbw_cipherbird_ed25519_keygen', [out.address.toJS]),
  'cipherbird_ed25519_keygen_from_seed':
      (Pointer<NativeType> seed, int seedLen, Pointer<NativeType> out) =>
          WebEngine.current.callInt(
            '_cbw_cipherbird_ed25519_keygen_from_seed',
            [seed.address.toJS, seedLen.toJS, out.address.toJS],
          ),
};
