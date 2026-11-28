part of '../web_platform.dart';

final Map<String, Function> _registry52 = {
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
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_suite2_open',
        [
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
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_suite2_suite_of': (Pointer<NativeType> envelope, int envLen) =>
      WebEngine.current.callInt('_cbw_cipherbird_suite2_suite_of', [
        envelope.address.toJS,
        envLen.toJS,
      ]),
  'cipherbird_session2_generate_prekey':
      (Pointer<NativeType> responderSigSecret, int sskLen) =>
          WebEngine.current.callStruct(
            '_cbw_cipherbird_session2_generate_prekey',
            [responderSigSecret.address.toJS, sskLen.toJS],
            CipherBirdKeyPair.size,
            CipherBirdKeyPair._new,
          ),
  'cipherbird_session2_verify_prekey':
      (
        Pointer<NativeType> bundle,
        int bundleLen,
        Pointer<NativeType> responderSigPublic,
        int rpkLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_session2_verify_prekey',
        [
          bundle.address.toJS,
          bundleLen.toJS,
          responderSigPublic.address.toJS,
          rpkLen.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_session2_initiate':
      (
        Pointer<NativeType> bundle,
        int bundleLen,
        Pointer<NativeType> responderSigPublic,
        int rpkLen,
        Pointer<NativeType> initiatorSigPublic,
        int ipkLen,
        Pointer<NativeType> initiatorSigSecret,
        int iskLen,
        Pointer<NativeType> outError,
      ) => Pointer<Void>._(
        WebEngine.current.callInt('_cbw_cipherbird_session2_initiate', [
          bundle.address.toJS,
          bundleLen.toJS,
          responderSigPublic.address.toJS,
          rpkLen.toJS,
          initiatorSigPublic.address.toJS,
          ipkLen.toJS,
          initiatorSigSecret.address.toJS,
          iskLen.toJS,
          outError.address.toJS,
        ]),
      ),
  'cipherbird_session2_handshake': (Pointer<NativeType> h) =>
      WebEngine.current.callStruct(
        '_cbw_cipherbird_session2_handshake',
        [h.address.toJS],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
};
