part of '../web_platform.dart';

final Map<String, Function> _registry11 = {
  'cipherbird_suite_open_with_media':
      (
        Pointer<NativeType> envelope,
        int envLen,
        Pointer<NativeType> keyMedia,
        int mediaLen,
        Pointer<NativeType> aad,
        int aadLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_suite_open_with_media',
        [
          envelope.address.toJS,
          envLen.toJS,
          keyMedia.address.toJS,
          mediaLen.toJS,
          aad.address.toJS,
          aadLen.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_suite_seal_with_keyring_device':
      (
        Pointer<NativeType> pt,
        int ptLen,
        Pointer<NativeType> kr,
        Pointer<NativeType> factorKey,
        int factorLen,
        Pointer<NativeType> aad,
        int aadLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_suite_seal_with_keyring_device',
        [
          pt.address.toJS,
          ptLen.toJS,
          kr.address.toJS,
          factorKey.address.toJS,
          factorLen.toJS,
          aad.address.toJS,
          aadLen.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_suite_open_with_keyring_device':
      (
        Pointer<NativeType> envelope,
        int envLen,
        Pointer<NativeType> kr,
        Pointer<NativeType> factorKey,
        int factorLen,
        Pointer<NativeType> aad,
        int aadLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_suite_open_with_keyring_device',
        [
          envelope.address.toJS,
          envLen.toJS,
          kr.address.toJS,
          factorKey.address.toJS,
          factorLen.toJS,
          aad.address.toJS,
          aadLen.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_suite_seal_with_keyring_passphrase':
      (
        Pointer<NativeType> pt,
        int ptLen,
        Pointer<NativeType> kr,
        Pointer<NativeType> passphrase,
        Pointer<NativeType> aad,
        int aadLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_suite_seal_with_keyring_passphrase',
        [
          pt.address.toJS,
          ptLen.toJS,
          kr.address.toJS,
          passphrase.address.toJS,
          aad.address.toJS,
          aadLen.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
};
