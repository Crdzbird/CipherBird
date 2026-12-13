part of '../web_platform.dart';

final Map<String, Function> _registry12 = {
  'cipherbird_suite_open_with_keyring_passphrase':
      (
        Pointer<NativeType> envelope,
        int envLen,
        Pointer<NativeType> kr,
        Pointer<NativeType> passphrase,
        Pointer<NativeType> aad,
        int aadLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_suite_open_with_keyring_passphrase',
        [
          envelope.address.toJS,
          envLen.toJS,
          kr.address.toJS,
          passphrase.address.toJS,
          aad.address.toJS,
          aadLen.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_suite_seal_threshold':
      (
        Pointer<NativeType> pt,
        int ptLen,
        int n,
        int k,
        Pointer<NativeType> aad,
        int aadLen,
        Pointer<NativeType> outShares,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_suite_seal_threshold',
        [
          pt.address.toJS,
          ptLen.toJS,
          n.toJS,
          k.toJS,
          aad.address.toJS,
          aadLen.toJS,
          outShares.address.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_suite_open_threshold':
      (
        Pointer<NativeType> envelope,
        int envLen,
        Pointer<NativeType> shares,
        int sharesLen,
        Pointer<NativeType> aad,
        int aadLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_suite_open_threshold',
        [
          envelope.address.toJS,
          envLen.toJS,
          shares.address.toJS,
          sharesLen.toJS,
          aad.address.toJS,
          aadLen.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_suite_evm_address': (Pointer<NativeType> publicKey, int pkLen) =>
      WebEngine.current.callStruct(
        '_cbw_cipherbird_suite_evm_address',
        [publicKey.address.toJS, pkLen.toJS],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_sealed_generate_recipient': (int tier) =>
      WebEngine.current.callStruct(
        '_cbw_cipherbird_sealed_generate_recipient',
        [tier.toJS],
        CipherBirdKeyPair.size,
        CipherBirdKeyPair._new,
      ),
  'cipherbird_sealed_generate_sender': (int tier) =>
      WebEngine.current.callStruct(
        '_cbw_cipherbird_sealed_generate_sender',
        [tier.toJS],
        CipherBirdKeyPair.size,
        CipherBirdKeyPair._new,
      ),
};
