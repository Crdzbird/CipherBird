part of '../web_platform.dart';

final Map<String, Function> _registry22 = {
  'cipherbird_open_from_file':
      (
        Pointer<NativeType> path,
        Pointer<NativeType> packet,
        Pointer<NativeType> aad,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_open_from_file',
        [path.address.toJS, packet.address.toJS, aad.address.toJS],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_entropy_from_bytes':
      (
        Pointer<NativeType> media,
        int mediaLen,
        int deterministic,
        double minBitsPerByte,
        int requireRct,
        Pointer<NativeType> outError,
      ) => Pointer<Void>._(
        WebEngine.current.callInt('_cbw_cipherbird_entropy_from_bytes', [
          media.address.toJS,
          mediaLen.toJS,
          deterministic.toJS,
          minBitsPerByte.toJS,
          requireRct.toJS,
          outError.address.toJS,
        ]),
      ),
  'cipherbird_key_from_bytes': (Pointer<NativeType> media, int mediaLen) =>
      WebEngine.current.callStruct(
        '_cbw_cipherbird_key_from_bytes',
        [media.address.toJS, mediaLen.toJS],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_seal_with_bytes':
      (
        Pointer<NativeType> media,
        int mediaLen,
        Pointer<NativeType> plaintext,
        Pointer<NativeType> aad,
        Pointer<NativeType> outError,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_seal_with_bytes',
        [
          media.address.toJS,
          mediaLen.toJS,
          plaintext.address.toJS,
          aad.address.toJS,
          outError.address.toJS,
        ],
        CipherBirdPacket.size,
        CipherBirdPacket._new,
      ),
  'cipherbird_open_with_bytes':
      (
        Pointer<NativeType> media,
        int mediaLen,
        Pointer<NativeType> packet,
        Pointer<NativeType> aad,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_open_with_bytes',
        [
          media.address.toJS,
          mediaLen.toJS,
          packet.address.toJS,
          aad.address.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_blake3': (Pointer<NativeType> msg, int msgLen, int outLen) =>
      WebEngine.current.callStruct(
        '_cbw_cipherbird_blake3',
        [msg.address.toJS, msgLen.toJS, outLen.toJS],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
};
