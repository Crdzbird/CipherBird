part of '../web_platform.dart';

final Map<String, Function> _registry53 = {
  'cipherbird_session2_claimed_initiator':
      (Pointer<NativeType> handshake, int hsLen) =>
          WebEngine.current.callStruct(
            '_cbw_cipherbird_session2_claimed_initiator',
            [handshake.address.toJS, hsLen.toJS],
            CipherBirdBufferResult.size,
            CipherBirdBufferResult._new,
          ),
  'cipherbird_session2_accept':
      (
        Pointer<NativeType> handshake,
        int hsLen,
        Pointer<NativeType> bundle,
        int bundleLen,
        Pointer<NativeType> prekeySecret,
        int pskLen,
        Pointer<NativeType> responderSigPublic,
        int rpkLen,
        Pointer<NativeType> responderSigSecret,
        int rskLen,
        Pointer<NativeType> expectedInitiatorSigPublic,
        int ipkLen,
        Pointer<NativeType> outError,
      ) => Pointer<Void>._(
        WebEngine.current.callInt('_cbw_cipherbird_session2_accept', [
          handshake.address.toJS,
          hsLen.toJS,
          bundle.address.toJS,
          bundleLen.toJS,
          prekeySecret.address.toJS,
          pskLen.toJS,
          responderSigPublic.address.toJS,
          rpkLen.toJS,
          responderSigSecret.address.toJS,
          rskLen.toJS,
          expectedInitiatorSigPublic.address.toJS,
          ipkLen.toJS,
          outError.address.toJS,
        ]),
      ),
  'cipherbird_session2_encrypt':
      (
        Pointer<NativeType> h,
        Pointer<NativeType> pt,
        int ptLen,
        Pointer<NativeType> aad,
        int aadLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_session2_encrypt',
        [
          h.address.toJS,
          pt.address.toJS,
          ptLen.toJS,
          aad.address.toJS,
          aadLen.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_session2_decrypt':
      (
        Pointer<NativeType> h,
        Pointer<NativeType> msg,
        int msgLen,
        Pointer<NativeType> aad,
        int aadLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_session2_decrypt',
        [
          h.address.toJS,
          msg.address.toJS,
          msgLen.toJS,
          aad.address.toJS,
          aadLen.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_session2_free': (Pointer<NativeType> h) => WebEngine.current
      .callVoid('_cbw_cipherbird_session2_free', [h.address.toJS]),
  'cipherbird_fips_available': () =>
      WebEngine.current.callInt('_cbw_cipherbird_fips_available', []),
  'cipherbird_fips_init':
      (Pointer<NativeType> moduleDir, Pointer<NativeType> configFile) =>
          WebEngine.current.callStruct(
            '_cbw_cipherbird_fips_init',
            [moduleDir.address.toJS, configFile.address.toJS],
            CipherBirdResult.size,
            CipherBirdResult._new,
          ),
};
