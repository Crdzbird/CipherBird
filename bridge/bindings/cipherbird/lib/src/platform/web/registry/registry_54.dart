part of '../web_platform.dart';

final Map<String, Function> _registry54 = {
  'cipherbird_suite2_seal':
      (
        Pointer<NativeType> plaintext,
        int ptLen,
        Pointer<NativeType> recipientKemPublic,
        int rpkLen,
        Pointer<NativeType> signerSigSecret,
        int sskLen,
        Pointer<NativeType> aad,
        int aadLen,
        int suite,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_suite2_seal', [
        plaintext.address.toJS,
        ptLen.toJS,
        recipientKemPublic.address.toJS,
        rpkLen.toJS,
        signerSigSecret.address.toJS,
        sskLen.toJS,
        aad.address.toJS,
        aadLen.toJS,
        suite.toJS,
        out.address.toJS,
      ]),
  'cipherbird_suite2_open':
      (
        Pointer<NativeType> envelope,
        int envLen,
        Pointer<NativeType> recipientKemSecret,
        int rskLen,
        Pointer<NativeType> recipientKemPublic,
        int rpkLen,
        Pointer<NativeType> signerSigPublic,
        int spkLen,
        Pointer<NativeType> aad,
        int aadLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_suite2_open', [
        envelope.address.toJS,
        envLen.toJS,
        recipientKemSecret.address.toJS,
        rskLen.toJS,
        recipientKemPublic.address.toJS,
        rpkLen.toJS,
        signerSigPublic.address.toJS,
        spkLen.toJS,
        aad.address.toJS,
        aadLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_suite2_suite_of':
      (
        Pointer<NativeType> envelope,
        int envLen,
        Pointer<NativeType> outSuite,
      ) => WebEngine.current.callInt('_cbw_cipherbird_suite2_suite_of', [
        envelope.address.toJS,
        envLen.toJS,
        outSuite.address.toJS,
      ]),
  'cipherbird_session2_generate_prekey':
      (
        Pointer<NativeType> responderSigSecret,
        int sskLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt(
        '_cbw_cipherbird_session2_generate_prekey',
        [responderSigSecret.address.toJS, sskLen.toJS, out.address.toJS],
      ),
  'cipherbird_session2_verify_prekey':
      (
        Pointer<NativeType> bundle,
        int bundleLen,
        Pointer<NativeType> responderSigPublic,
        int rpkLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_session2_verify_prekey', [
        bundle.address.toJS,
        bundleLen.toJS,
        responderSigPublic.address.toJS,
        rpkLen.toJS,
        out.address.toJS,
      ]),
};
