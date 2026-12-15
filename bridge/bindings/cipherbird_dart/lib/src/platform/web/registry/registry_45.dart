part of '../web_platform.dart';

final Map<String, Function> _registry45 = {
  'cipherbird_stego_embed_keyed_bytes':
      (
        Pointer<NativeType> cover,
        int coverLen,
        int format,
        Pointer<NativeType> payload,
        int payloadLen,
        Pointer<NativeType> key,
        int keyLen,
        Pointer<NativeType> out,
      ) =>
          WebEngine.current.callInt('_cbw_cipherbird_stego_embed_keyed_bytes', [
            cover.address.toJS,
            coverLen.toJS,
            format.toJS,
            payload.address.toJS,
            payloadLen.toJS,
            key.address.toJS,
            keyLen.toJS,
            out.address.toJS,
          ]),
  'cipherbird_stego_extract_keyed_bytes':
      (
        Pointer<NativeType> stego,
        int stegoLen,
        int format,
        Pointer<NativeType> key,
        int keyLen,
        Pointer<NativeType> out,
      ) => WebEngine.current
          .callInt('_cbw_cipherbird_stego_extract_keyed_bytes', [
            stego.address.toJS,
            stegoLen.toJS,
            format.toJS,
            key.address.toJS,
            keyLen.toJS,
            out.address.toJS,
          ]),
  'cipherbird_stego_embed_encrypted_bytes':
      (
        Pointer<NativeType> cover,
        int coverLen,
        int format,
        Pointer<NativeType> plaintext,
        int ptLen,
        Pointer<NativeType> masterKey,
        int keyLen,
        Pointer<NativeType> out,
      ) => WebEngine.current
          .callInt('_cbw_cipherbird_stego_embed_encrypted_bytes', [
            cover.address.toJS,
            coverLen.toJS,
            format.toJS,
            plaintext.address.toJS,
            ptLen.toJS,
            masterKey.address.toJS,
            keyLen.toJS,
            out.address.toJS,
          ]),
  'cipherbird_stego_extract_decrypt_bytes':
      (
        Pointer<NativeType> stego,
        int stegoLen,
        int format,
        Pointer<NativeType> masterKey,
        int keyLen,
        Pointer<NativeType> out,
      ) => WebEngine.current
          .callInt('_cbw_cipherbird_stego_extract_decrypt_bytes', [
            stego.address.toJS,
            stegoLen.toJS,
            format.toJS,
            masterKey.address.toJS,
            keyLen.toJS,
            out.address.toJS,
          ]),
};
