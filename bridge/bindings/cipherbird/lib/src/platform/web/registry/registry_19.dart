part of '../web_platform.dart';

final Map<String, Function> _registry19 = {
  'cipherbird_vault_open_boosted':
      (
        Pointer<NativeType> vault,
        Pointer<NativeType> packet,
        Pointer<NativeType> aad,
        Pointer<NativeType> boost,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_vault_open_boosted',
        [
          vault.address.toJS,
          packet.address.toJS,
          aad.address.toJS,
          boost.address.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_vault_public_key': (Pointer<NativeType> vault) =>
      WebEngine.current.callStruct(
        '_cbw_cipherbird_vault_public_key',
        [vault.address.toJS],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_packet_serialise': (Pointer<NativeType> packet) =>
      WebEngine.current.callStruct(
        '_cbw_cipherbird_packet_serialise',
        [packet.address.toJS],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_packet_deserialise':
      (Pointer<NativeType> data, int len, Pointer<NativeType> outError) =>
          WebEngine.current.callStruct(
            '_cbw_cipherbird_packet_deserialise',
            [data.address.toJS, len.toJS, outError.address.toJS],
            CipherBirdPacket.size,
            CipherBirdPacket._new,
          ),
  'cipherbird_vault_free': (Pointer<NativeType> vault) => WebEngine.current
      .callVoid('_cbw_cipherbird_vault_free', [vault.address.toJS]),
  'cipherbird_asym_bundle_generate': () => WebEngine.current.callStruct(
    '_cbw_cipherbird_asym_bundle_generate',
    [],
    CipherBirdAsymBundle.size,
    CipherBirdAsymBundle._new,
  ),
  'cipherbird_asym_vault_seal':
      (
        Pointer<NativeType> sender,
        Pointer<NativeType> recipientBoxPub,
        int rpubLen,
        Pointer<NativeType> plaintext,
        int ptLen,
        Pointer<NativeType> aad,
        Pointer<NativeType> outError,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_asym_vault_seal',
        [
          sender.address.toJS,
          recipientBoxPub.address.toJS,
          rpubLen.toJS,
          plaintext.address.toJS,
          ptLen.toJS,
          aad.address.toJS,
          outError.address.toJS,
        ],
        CipherBirdPacket.size,
        CipherBirdPacket._new,
      ),
  'cipherbird_asym_vault_open':
      (
        Pointer<NativeType> packet,
        Pointer<NativeType> recipient,
        Pointer<NativeType> senderSignPub,
        int spubLen,
        Pointer<NativeType> aad,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_asym_vault_open',
        [
          packet.address.toJS,
          recipient.address.toJS,
          senderSignPub.address.toJS,
          spubLen.toJS,
          aad.address.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
};
