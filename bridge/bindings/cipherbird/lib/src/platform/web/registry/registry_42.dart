part of '../web_platform.dart';

final Map<String, Function> _registry42 = {
  'cipherbird_stego_embed':
      (
        Pointer<NativeType> coverPath,
        Pointer<NativeType> payload,
        int payloadLen,
        Pointer<NativeType> outputPath,
      ) => WebEngine.current.callInt('_cbw_cipherbird_stego_embed', [
        coverPath.address.toJS,
        payload.address.toJS,
        payloadLen.toJS,
        outputPath.address.toJS,
      ]),
  'cipherbird_stego_extract':
      (Pointer<NativeType> stegoPath, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_stego_extract', [
            stegoPath.address.toJS,
            out.address.toJS,
          ]),
  'cipherbird_stego_capacity':
      (Pointer<NativeType> coverPath, Pointer<NativeType> outCapacity) =>
          WebEngine.current.callInt('_cbw_cipherbird_stego_capacity', [
            coverPath.address.toJS,
            outCapacity.address.toJS,
          ]),
  'cipherbird_stego_embed_keyed':
      (
        Pointer<NativeType> coverPath,
        Pointer<NativeType> payload,
        int payloadLen,
        Pointer<NativeType> outputPath,
        Pointer<NativeType> key,
        int keyLen,
      ) => WebEngine.current.callInt('_cbw_cipherbird_stego_embed_keyed', [
        coverPath.address.toJS,
        payload.address.toJS,
        payloadLen.toJS,
        outputPath.address.toJS,
        key.address.toJS,
        keyLen.toJS,
      ]),
  'cipherbird_stego_extract_keyed':
      (
        Pointer<NativeType> stegoPath,
        Pointer<NativeType> key,
        int keyLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_stego_extract_keyed', [
        stegoPath.address.toJS,
        key.address.toJS,
        keyLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_stego_embed_encrypted':
      (
        Pointer<NativeType> coverPath,
        Pointer<NativeType> plaintext,
        int ptLen,
        Pointer<NativeType> outputPath,
        Pointer<NativeType> masterKey,
        int keyLen,
      ) => WebEngine.current.callInt('_cbw_cipherbird_stego_embed_encrypted', [
        coverPath.address.toJS,
        plaintext.address.toJS,
        ptLen.toJS,
        outputPath.address.toJS,
        masterKey.address.toJS,
        keyLen.toJS,
      ]),
  'cipherbird_stego_extract_decrypt':
      (
        Pointer<NativeType> stegoPath,
        Pointer<NativeType> masterKey,
        int keyLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_stego_extract_decrypt', [
        stegoPath.address.toJS,
        masterKey.address.toJS,
        keyLen.toJS,
        out.address.toJS,
      ]),
};
