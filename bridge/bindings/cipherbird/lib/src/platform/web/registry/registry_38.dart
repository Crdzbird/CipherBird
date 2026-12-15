part of '../web_platform.dart';

final Map<String, Function> _registry38 = {
  'cipherbird_oprf_blind_evaluate':
      (
        Pointer<NativeType> sk,
        int skLen,
        Pointer<NativeType> blindedElement,
        int beLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_oprf_blind_evaluate', [
        sk.address.toJS,
        skLen.toJS,
        blindedElement.address.toJS,
        beLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_oprf_finalize':
      (
        Pointer<NativeType> input,
        int inputLen,
        Pointer<NativeType> blind,
        int blindLen,
        Pointer<NativeType> evaluatedElement,
        int eeLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_oprf_finalize', [
        input.address.toJS,
        inputLen.toJS,
        blind.address.toJS,
        blindLen.toJS,
        evaluatedElement.address.toJS,
        eeLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_oprf_evaluate':
      (
        Pointer<NativeType> sk,
        int skLen,
        Pointer<NativeType> input,
        int inputLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_oprf_evaluate', [
        sk.address.toJS,
        skLen.toJS,
        input.address.toJS,
        inputLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_opaque_record_free': (Pointer<NativeType> r) => WebEngine.current
      .callVoid('_cbw_cipherbird_opaque_record_free', [r.address.toJS]),
  'cipherbird_opaque_ke1_free': (Pointer<NativeType> k) => WebEngine.current
      .callVoid('_cbw_cipherbird_opaque_ke1_free', [k.address.toJS]),
  'cipherbird_opaque_ke2_free': (Pointer<NativeType> k) => WebEngine.current
      .callVoid('_cbw_cipherbird_opaque_ke2_free', [k.address.toJS]),
  'cipherbird_opaque_ke3_free': (Pointer<NativeType> k) => WebEngine.current
      .callVoid('_cbw_cipherbird_opaque_ke3_free', [k.address.toJS]),
  'cipherbird_opaque_registration_request':
      (
        Pointer<NativeType> password,
        int passwordLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt(
        '_cbw_cipherbird_opaque_registration_request',
        [password.address.toJS, passwordLen.toJS, out.address.toJS],
      ),
  'cipherbird_opaque_registration_response':
      (
        Pointer<NativeType> request,
        int requestLen,
        Pointer<NativeType> serverPublicKey,
        int spkLen,
        Pointer<NativeType> credentialIdentifier,
        int ciLen,
        Pointer<NativeType> oprfSeed,
        int seedLen,
        Pointer<NativeType> out,
      ) => WebEngine.current
          .callInt('_cbw_cipherbird_opaque_registration_response', [
            request.address.toJS,
            requestLen.toJS,
            serverPublicKey.address.toJS,
            spkLen.toJS,
            credentialIdentifier.address.toJS,
            ciLen.toJS,
            oprfSeed.address.toJS,
            seedLen.toJS,
            out.address.toJS,
          ]),
};
