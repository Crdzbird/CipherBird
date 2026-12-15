part of '../web_platform.dart';

final Map<String, Function> _registry17 = {
  'cipherbird_sealedbox_encrypt':
      (
        Pointer<NativeType> plaintext,
        int ptLen,
        Pointer<NativeType> recipientPub,
        int rpubLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_sealedbox_encrypt', [
        plaintext.address.toJS,
        ptLen.toJS,
        recipientPub.address.toJS,
        rpubLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_sealedbox_decrypt':
      (
        Pointer<NativeType> ciphertext,
        int ctLen,
        Pointer<NativeType> recipientPub,
        int rpubLen,
        Pointer<NativeType> recipientSec,
        int rsecLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_sealedbox_decrypt', [
        ciphertext.address.toJS,
        ctLen.toJS,
        recipientPub.address.toJS,
        rpubLen.toJS,
        recipientSec.address.toJS,
        rsecLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_vault_create':
      (
        Pointer<NativeType> masterKey,
        int mkLen,
        int kdfPreset,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_vault_create', [
        masterKey.address.toJS,
        mkLen.toJS,
        kdfPreset.toJS,
        out.address.toJS,
      ]),
  'cipherbird_vault_from_entropy':
      (Pointer<NativeType> entropy, int kdfPreset, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_vault_from_entropy', [
            entropy.address.toJS,
            kdfPreset.toJS,
            out.address.toJS,
          ]),
  'cipherbird_vault_seal':
      (
        Pointer<NativeType> vault,
        Pointer<NativeType> plaintext,
        int ptLen,
        Pointer<NativeType> aad,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_vault_seal', [
        vault.address.toJS,
        plaintext.address.toJS,
        ptLen.toJS,
        aad.address.toJS,
        out.address.toJS,
      ]),
  'cipherbird_vault_seal_boosted':
      (
        Pointer<NativeType> vault,
        Pointer<NativeType> plaintext,
        int ptLen,
        Pointer<NativeType> aad,
        Pointer<NativeType> boost,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_vault_seal_boosted', [
        vault.address.toJS,
        plaintext.address.toJS,
        ptLen.toJS,
        aad.address.toJS,
        boost.address.toJS,
        out.address.toJS,
      ]),
};
