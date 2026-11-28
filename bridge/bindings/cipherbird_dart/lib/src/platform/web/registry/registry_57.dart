part of '../web_platform.dart';

final Map<String, Function> _registry57 = {
  'cipherbird_fips_envelope_add_key_slot':
      (Pointer<NativeType> h, Pointer<NativeType> factor, int len) =>
          WebEngine.current.callStruct(
            '_cbw_cipherbird_fips_envelope_add_key_slot',
            [h.address.toJS, factor.address.toJS, len.toJS],
            CipherBirdResult.size,
            CipherBirdResult._new,
          ),
  'cipherbird_fips_envelope_unlock_with_passphrase':
      (Pointer<NativeType> h, Pointer<NativeType> passphrase, int len) =>
          WebEngine.current.callStruct(
            '_cbw_cipherbird_fips_envelope_unlock_with_passphrase',
            [h.address.toJS, passphrase.address.toJS, len.toJS],
            CipherBirdBufferResult.size,
            CipherBirdBufferResult._new,
          ),
  'cipherbird_fips_envelope_unlock_with_key':
      (Pointer<NativeType> h, Pointer<NativeType> factor, int len) =>
          WebEngine.current.callStruct(
            '_cbw_cipherbird_fips_envelope_unlock_with_key',
            [h.address.toJS, factor.address.toJS, len.toJS],
            CipherBirdBufferResult.size,
            CipherBirdBufferResult._new,
          ),
  'cipherbird_fips_envelope_remove_slot': (Pointer<NativeType> h, int index) =>
      WebEngine.current.callStruct(
        '_cbw_cipherbird_fips_envelope_remove_slot',
        [h.address.toJS, index.toJS],
        CipherBirdResult.size,
        CipherBirdResult._new,
      ),
  'cipherbird_fips_envelope_slot_count': (Pointer<NativeType> h) => WebEngine
      .current
      .callInt('_cbw_cipherbird_fips_envelope_slot_count', [h.address.toJS]),
  'cipherbird_fips_envelope_serialise': (Pointer<NativeType> h) =>
      WebEngine.current.callStruct(
        '_cbw_cipherbird_fips_envelope_serialise',
        [h.address.toJS],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_fips_envelope_free': (Pointer<NativeType> h) => WebEngine.current
      .callVoid('_cbw_cipherbird_fips_envelope_free', [h.address.toJS]),
  'cipherbird_fips_hpke_p256_seal':
      (
        Pointer<NativeType> pkR,
        int pkRLen,
        Pointer<NativeType> info,
        int infoLen,
        Pointer<NativeType> aad,
        int aadLen,
        Pointer<NativeType> pt,
        int ptLen,
        Pointer<NativeType> outEnc,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_fips_hpke_p256_seal',
        [
          pkR.address.toJS,
          pkRLen.toJS,
          info.address.toJS,
          infoLen.toJS,
          aad.address.toJS,
          aadLen.toJS,
          pt.address.toJS,
          ptLen.toJS,
          outEnc.address.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
};
