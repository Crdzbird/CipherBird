part of '../web_platform.dart';

final Map<String, Function> _registry22 = {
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
  'cipherbird_blake3_keyed':
      (
        Pointer<NativeType> msg,
        int msgLen,
        Pointer<NativeType> key,
        int keyLen,
        int outLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_blake3_keyed',
        [
          msg.address.toJS,
          msgLen.toJS,
          key.address.toJS,
          keyLen.toJS,
          outLen.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_blake3_derive_key':
      (
        Pointer<NativeType> context,
        Pointer<NativeType> ikm,
        int ikmLen,
        int outLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_blake3_derive_key',
        [context.address.toJS, ikm.address.toJS, ikmLen.toJS, outLen.toJS],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_blake3_hasher_create': (Pointer<NativeType> key, int keyLen) =>
      Pointer<Void>._(
        WebEngine.current.callInt('_cbw_cipherbird_blake3_hasher_create', [
          key.address.toJS,
          keyLen.toJS,
        ]),
      ),
  'cipherbird_blake3_hasher_update':
      (Pointer<NativeType> h, Pointer<NativeType> data, int len) =>
          WebEngine.current.callInt('_cbw_cipherbird_blake3_hasher_update', [
            h.address.toJS,
            data.address.toJS,
            len.toJS,
          ]),
};
