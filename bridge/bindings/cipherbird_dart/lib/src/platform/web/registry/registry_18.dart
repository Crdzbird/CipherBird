part of '../web_platform.dart';

final Map<String, Function> _registry18 = {
  'cipherbird_sealedbox_decrypt':
      (
        Pointer<NativeType> ciphertext,
        int ctLen,
        Pointer<NativeType> recipientPub,
        int rpubLen,
        Pointer<NativeType> recipientSec,
        int rsecLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_sealedbox_decrypt',
        [
          ciphertext.address.toJS,
          ctLen.toJS,
          recipientPub.address.toJS,
          rpubLen.toJS,
          recipientSec.address.toJS,
          rsecLen.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_vault_create':
      (Pointer<NativeType> masterKey, int mkLen, int kdfPreset) =>
          Pointer<Void>._(
            WebEngine.current.callInt('_cbw_cipherbird_vault_create', [
              masterKey.address.toJS,
              mkLen.toJS,
              kdfPreset.toJS,
            ]),
          ),
  'cipherbird_vault_from_entropy':
      (Pointer<NativeType> entropy, int kdfPreset) => Pointer<Void>._(
        WebEngine.current.callInt('_cbw_cipherbird_vault_from_entropy', [
          entropy.address.toJS,
          kdfPreset.toJS,
        ]),
      ),
  'cipherbird_vault_seal':
      (
        Pointer<NativeType> vault,
        Pointer<NativeType> plaintext,
        int ptLen,
        Pointer<NativeType> aad,
        Pointer<NativeType> outError,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_vault_seal',
        [
          vault.address.toJS,
          plaintext.address.toJS,
          ptLen.toJS,
          aad.address.toJS,
          outError.address.toJS,
        ],
        CipherBirdPacket.size,
        CipherBirdPacket._new,
      ),
  'cipherbird_vault_seal_boosted':
      (
        Pointer<NativeType> vault,
        Pointer<NativeType> plaintext,
        int ptLen,
        Pointer<NativeType> aad,
        Pointer<NativeType> boost,
        Pointer<NativeType> outError,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_vault_seal_boosted',
        [
          vault.address.toJS,
          plaintext.address.toJS,
          ptLen.toJS,
          aad.address.toJS,
          boost.address.toJS,
          outError.address.toJS,
        ],
        CipherBirdPacket.size,
        CipherBirdPacket._new,
      ),
  'cipherbird_vault_open':
      (
        Pointer<NativeType> vault,
        Pointer<NativeType> packet,
        Pointer<NativeType> aad,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_vault_open',
        [vault.address.toJS, packet.address.toJS, aad.address.toJS],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
};
