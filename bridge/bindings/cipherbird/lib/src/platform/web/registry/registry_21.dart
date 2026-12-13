part of '../web_platform.dart';

final Map<String, Function> _registry21 = {
  'cipherbird_entropy_asym_bundle':
      (Pointer<NativeType> h, Pointer<NativeType> outError) =>
          WebEngine.current.callStruct(
            '_cbw_cipherbird_entropy_asym_bundle',
            [h.address.toJS, outError.address.toJS],
            CipherBirdAsymBundle.size,
            CipherBirdAsymBundle._new,
          ),
  'cipherbird_entropy_refresh': (Pointer<NativeType> h) => WebEngine.current
      .callVoid('_cbw_cipherbird_entropy_refresh', [h.address.toJS]),
  'cipherbird_entropy_free': (Pointer<NativeType> h) => WebEngine.current
      .callVoid('_cbw_cipherbird_entropy_free', [h.address.toJS]),
  'cipherbird_key_from_file': (Pointer<NativeType> path) =>
      WebEngine.current.callStruct(
        '_cbw_cipherbird_key_from_file',
        [path.address.toJS],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_seal_from_file':
      (
        Pointer<NativeType> path,
        Pointer<NativeType> plaintext,
        Pointer<NativeType> aad,
        Pointer<NativeType> outError,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_seal_from_file',
        [
          path.address.toJS,
          plaintext.address.toJS,
          aad.address.toJS,
          outError.address.toJS,
        ],
        CipherBirdPacket.size,
        CipherBirdPacket._new,
      ),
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
};
