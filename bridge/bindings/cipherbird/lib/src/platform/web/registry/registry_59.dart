part of '../web_platform.dart';

final Map<String, Function> _registry59 = {
  'cipherbird_fips_envelope_unlock_with_key':
      (
        Pointer<NativeType> h,
        Pointer<NativeType> factor,
        int len,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt(
        '_cbw_cipherbird_fips_envelope_unlock_with_key',
        [h.address.toJS, factor.address.toJS, len.toJS, out.address.toJS],
      ),
  'cipherbird_fips_envelope_remove_slot': (Pointer<NativeType> h, int index) =>
      WebEngine.current.callInt('_cbw_cipherbird_fips_envelope_remove_slot', [
        h.address.toJS,
        index.toJS,
      ]),
  'cipherbird_fips_envelope_slot_count': (Pointer<NativeType> h) => WebEngine
      .current
      .callInt('_cbw_cipherbird_fips_envelope_slot_count', [h.address.toJS]),
  'cipherbird_fips_envelope_serialise':
      (Pointer<NativeType> h, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_fips_envelope_serialise', [
            h.address.toJS,
            out.address.toJS,
          ]),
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
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_fips_hpke_p256_seal', [
        pkR.address.toJS,
        pkRLen.toJS,
        info.address.toJS,
        infoLen.toJS,
        aad.address.toJS,
        aadLen.toJS,
        pt.address.toJS,
        ptLen.toJS,
        outEnc.address.toJS,
        out.address.toJS,
      ]),
  'cipherbird_fips_hpke_p256_open':
      (
        Pointer<NativeType> enc,
        int encLen,
        Pointer<NativeType> skR,
        int skRLen,
        Pointer<NativeType> pkR,
        int pkRLen,
        Pointer<NativeType> info,
        int infoLen,
        Pointer<NativeType> aad,
        int aadLen,
        Pointer<NativeType> ct,
        int ctLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_fips_hpke_p256_open', [
        enc.address.toJS,
        encLen.toJS,
        skR.address.toJS,
        skRLen.toJS,
        pkR.address.toJS,
        pkRLen.toJS,
        info.address.toJS,
        infoLen.toJS,
        aad.address.toJS,
        aadLen.toJS,
        ct.address.toJS,
        ctLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_version': () =>
      Pointer<Utf8>._(WebEngine.current.callInt('_cbw_cipherbird_version', [])),
  'cipherbird_abi_version': () =>
      WebEngine.current.callInt('_cbw_cipherbird_abi_version', []),
  'cipherbird_features': () =>
      WebEngine.current.callInt('_cbw_cipherbird_features', []),
};
