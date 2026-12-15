part of '../web_platform.dart';

final Map<String, Function> _registry12 = {
  'cipherbird_suite_seal_threshold':
      (
        Pointer<NativeType> pt,
        int ptLen,
        int n,
        int k,
        Pointer<NativeType> aad,
        int aadLen,
        Pointer<NativeType> outShares,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_suite_seal_threshold', [
        pt.address.toJS,
        ptLen.toJS,
        n.toJS,
        k.toJS,
        aad.address.toJS,
        aadLen.toJS,
        outShares.address.toJS,
        out.address.toJS,
      ]),
  'cipherbird_suite_open_threshold':
      (
        Pointer<NativeType> envelope,
        int envLen,
        Pointer<NativeType> shares,
        int sharesLen,
        Pointer<NativeType> aad,
        int aadLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_suite_open_threshold', [
        envelope.address.toJS,
        envLen.toJS,
        shares.address.toJS,
        sharesLen.toJS,
        aad.address.toJS,
        aadLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_suite_evm_address':
      (Pointer<NativeType> publicKey, int pkLen, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_suite_evm_address', [
            publicKey.address.toJS,
            pkLen.toJS,
            out.address.toJS,
          ]),
  'cipherbird_sealed_generate_recipient': (int tier, Pointer<NativeType> out) =>
      WebEngine.current.callInt('_cbw_cipherbird_sealed_generate_recipient', [
        tier.toJS,
        out.address.toJS,
      ]),
  'cipherbird_sealed_generate_sender': (int tier, Pointer<NativeType> out) =>
      WebEngine.current.callInt('_cbw_cipherbird_sealed_generate_sender', [
        tier.toJS,
        out.address.toJS,
      ]),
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
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_sealed_seal', [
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
        out.address.toJS,
      ]),
};
