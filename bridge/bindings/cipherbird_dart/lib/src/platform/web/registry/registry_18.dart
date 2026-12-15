part of '../web_platform.dart';

final Map<String, Function> _registry18 = {
  'cipherbird_vault_open':
      (
        Pointer<NativeType> vault,
        Pointer<NativeType> packet,
        Pointer<NativeType> aad,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_vault_open', [
        vault.address.toJS,
        packet.address.toJS,
        aad.address.toJS,
        out.address.toJS,
      ]),
  'cipherbird_vault_open_boosted':
      (
        Pointer<NativeType> vault,
        Pointer<NativeType> packet,
        Pointer<NativeType> aad,
        Pointer<NativeType> boost,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_vault_open_boosted', [
        vault.address.toJS,
        packet.address.toJS,
        aad.address.toJS,
        boost.address.toJS,
        out.address.toJS,
      ]),
  'cipherbird_vault_public_key':
      (Pointer<NativeType> vault, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_vault_public_key', [
            vault.address.toJS,
            out.address.toJS,
          ]),
  'cipherbird_packet_serialise':
      (Pointer<NativeType> packet, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_packet_serialise', [
            packet.address.toJS,
            out.address.toJS,
          ]),
  'cipherbird_packet_deserialise':
      (Pointer<NativeType> data, int len, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_packet_deserialise', [
            data.address.toJS,
            len.toJS,
            out.address.toJS,
          ]),
  'cipherbird_vault_free': (Pointer<NativeType> vault) => WebEngine.current
      .callVoid('_cbw_cipherbird_vault_free', [vault.address.toJS]),
  'cipherbird_asym_bundle_generate': (Pointer<NativeType> out) => WebEngine
      .current
      .callInt('_cbw_cipherbird_asym_bundle_generate', [out.address.toJS]),
  'cipherbird_asym_vault_seal':
      (
        Pointer<NativeType> sender,
        Pointer<NativeType> recipientBoxPub,
        int rpubLen,
        Pointer<NativeType> plaintext,
        int ptLen,
        Pointer<NativeType> aad,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_asym_vault_seal', [
        sender.address.toJS,
        recipientBoxPub.address.toJS,
        rpubLen.toJS,
        plaintext.address.toJS,
        ptLen.toJS,
        aad.address.toJS,
        out.address.toJS,
      ]),
  'cipherbird_asym_vault_open':
      (
        Pointer<NativeType> packet,
        Pointer<NativeType> recipient,
        Pointer<NativeType> senderSignPub,
        int spubLen,
        Pointer<NativeType> aad,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_asym_vault_open', [
        packet.address.toJS,
        recipient.address.toJS,
        senderSignPub.address.toJS,
        spubLen.toJS,
        aad.address.toJS,
        out.address.toJS,
      ]),
  'cipherbird_entropy_from_file':
      (Pointer<NativeType> path, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_entropy_from_file', [
            path.address.toJS,
            out.address.toJS,
          ]),
};
