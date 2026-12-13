part of '../web_platform.dart';

final Map<String, Function> _registry13 = {
  'cipherbird_sealed_seal':
      (
        int tier,
        Pointer<NativeType> pt,
        int ptLen,
        Pointer<NativeType> recipientPublic,
        int rpubLen,
        Pointer<NativeType> senderSecret,
        int ssecLen,
        Pointer<NativeType> aad,
        int aadLen,
        Pointer<NativeType> purpose,
        int purposeLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_sealed_seal',
        [
          tier.toJS,
          pt.address.toJS,
          ptLen.toJS,
          recipientPublic.address.toJS,
          rpubLen.toJS,
          senderSecret.address.toJS,
          ssecLen.toJS,
          aad.address.toJS,
          aadLen.toJS,
          purpose.address.toJS,
          purposeLen.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_sealed_open':
      (
        int tier,
        Pointer<NativeType> envelope,
        int envLen,
        Pointer<NativeType> recipientSecret,
        int rsecLen,
        Pointer<NativeType> recipientPublic,
        int rpubLen,
        Pointer<NativeType> senderPublic,
        int spubLen,
        Pointer<NativeType> aad,
        int aadLen,
        Pointer<NativeType> purpose,
        int purposeLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_sealed_open',
        [
          tier.toJS,
          envelope.address.toJS,
          envLen.toJS,
          recipientSecret.address.toJS,
          rsecLen.toJS,
          recipientPublic.address.toJS,
          rpubLen.toJS,
          senderPublic.address.toJS,
          spubLen.toJS,
          aad.address.toJS,
          aadLen.toJS,
          purpose.address.toJS,
          purposeLen.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_sealed_inspect': (Pointer<NativeType> envelope, int envLen) =>
      WebEngine.current.callStruct(
        '_cbw_cipherbird_sealed_inspect',
        [envelope.address.toJS, envLen.toJS],
        CipherBirdSealedInfo.size,
        CipherBirdSealedInfo._new,
      ),
  'cipherbird_sealed_addressed_to':
      (
        Pointer<NativeType> envelope,
        int envLen,
        Pointer<NativeType> recipientPublic,
        int rpubLen,
      ) => WebEngine.current.callInt('_cbw_cipherbird_sealed_addressed_to', [
        envelope.address.toJS,
        envLen.toJS,
        recipientPublic.address.toJS,
        rpubLen.toJS,
      ]),
};
