part of '../web_platform.dart';

final Map<String, Function> _registry17 = {
  'cipherbird_x25519_shared_secret':
      (
        Pointer<NativeType> ourSecret,
        int ourLen,
        Pointer<NativeType> theirPublic,
        int theirLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_x25519_shared_secret',
        [
          ourSecret.address.toJS,
          ourLen.toJS,
          theirPublic.address.toJS,
          theirLen.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_box_keygen': () => WebEngine.current.callStruct(
    '_cbw_cipherbird_box_keygen',
    [],
    CipherBirdKeyPair.size,
    CipherBirdKeyPair._new,
  ),
  'cipherbird_box_encrypt':
      (
        Pointer<NativeType> plaintext,
        int ptLen,
        Pointer<NativeType> recipientPub,
        int rpubLen,
        Pointer<NativeType> senderSec,
        int ssecLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_box_encrypt',
        [
          plaintext.address.toJS,
          ptLen.toJS,
          recipientPub.address.toJS,
          rpubLen.toJS,
          senderSec.address.toJS,
          ssecLen.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_box_decrypt':
      (
        Pointer<NativeType> ciphertext,
        int ctLen,
        Pointer<NativeType> senderPub,
        int spubLen,
        Pointer<NativeType> recipientSec,
        int rsecLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_box_decrypt',
        [
          ciphertext.address.toJS,
          ctLen.toJS,
          senderPub.address.toJS,
          spubLen.toJS,
          recipientSec.address.toJS,
          rsecLen.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_sealedbox_encrypt':
      (
        Pointer<NativeType> plaintext,
        int ptLen,
        Pointer<NativeType> recipientPub,
        int rpubLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_sealedbox_encrypt',
        [
          plaintext.address.toJS,
          ptLen.toJS,
          recipientPub.address.toJS,
          rpubLen.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
};
