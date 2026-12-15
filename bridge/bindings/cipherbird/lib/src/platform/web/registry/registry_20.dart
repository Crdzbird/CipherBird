part of '../web_platform.dart';

final Map<String, Function> _registry20 = {
  'cipherbird_seal_from_file':
      (
        Pointer<NativeType> path,
        Pointer<NativeType> plaintext,
        Pointer<NativeType> aad,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_seal_from_file', [
        path.address.toJS,
        plaintext.address.toJS,
        aad.address.toJS,
        out.address.toJS,
      ]),
  'cipherbird_open_from_file':
      (
        Pointer<NativeType> path,
        Pointer<NativeType> packet,
        Pointer<NativeType> aad,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_open_from_file', [
        path.address.toJS,
        packet.address.toJS,
        aad.address.toJS,
        out.address.toJS,
      ]),
  'cipherbird_entropy_from_bytes':
      (
        Pointer<NativeType> media,
        int mediaLen,
        int deterministic,
        double minBitsPerByte,
        int requireRct,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_entropy_from_bytes', [
        media.address.toJS,
        mediaLen.toJS,
        deterministic.toJS,
        minBitsPerByte.toJS,
        requireRct.toJS,
        out.address.toJS,
      ]),
  'cipherbird_key_from_bytes':
      (Pointer<NativeType> media, int mediaLen, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_key_from_bytes', [
            media.address.toJS,
            mediaLen.toJS,
            out.address.toJS,
          ]),
  'cipherbird_seal_with_bytes':
      (
        Pointer<NativeType> media,
        int mediaLen,
        Pointer<NativeType> plaintext,
        Pointer<NativeType> aad,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_seal_with_bytes', [
        media.address.toJS,
        mediaLen.toJS,
        plaintext.address.toJS,
        aad.address.toJS,
        out.address.toJS,
      ]),
  'cipherbird_open_with_bytes':
      (
        Pointer<NativeType> media,
        int mediaLen,
        Pointer<NativeType> packet,
        Pointer<NativeType> aad,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_open_with_bytes', [
        media.address.toJS,
        mediaLen.toJS,
        packet.address.toJS,
        aad.address.toJS,
        out.address.toJS,
      ]),
  'cipherbird_blake3':
      (
        Pointer<NativeType> msg,
        int msgLen,
        int outLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_blake3', [
        msg.address.toJS,
        msgLen.toJS,
        outLen.toJS,
        out.address.toJS,
      ]),
};
