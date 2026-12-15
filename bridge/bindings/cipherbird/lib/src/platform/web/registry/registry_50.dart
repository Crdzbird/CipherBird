part of '../web_platform.dart';

final Map<String, Function> _registry50 = {
  'cipherbird_drbg_instantiate':
      (
        Pointer<NativeType> entropy,
        int entropyLen,
        Pointer<NativeType> nonce,
        int nonceLen,
        Pointer<NativeType> personalization,
        int persoLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_drbg_instantiate', [
        entropy.address.toJS,
        entropyLen.toJS,
        nonce.address.toJS,
        nonceLen.toJS,
        personalization.address.toJS,
        persoLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_drbg_generate':
      (
        Pointer<NativeType> h,
        int numBytes,
        Pointer<NativeType> additional,
        int additionalLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_drbg_generate', [
        h.address.toJS,
        numBytes.toJS,
        additional.address.toJS,
        additionalLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_drbg_reseed':
      (
        Pointer<NativeType> h,
        Pointer<NativeType> entropy,
        int entropyLen,
        Pointer<NativeType> additional,
        int additionalLen,
      ) => WebEngine.current.callInt('_cbw_cipherbird_drbg_reseed', [
        h.address.toJS,
        entropy.address.toJS,
        entropyLen.toJS,
        additional.address.toJS,
        additionalLen.toJS,
      ]),
  'cipherbird_drbg_free': (Pointer<NativeType> h) =>
      WebEngine.current.callVoid('_cbw_cipherbird_drbg_free', [h.address.toJS]),
  'cipherbird_fortuna_new': (Pointer<NativeType> out) => WebEngine.current
      .callInt('_cbw_cipherbird_fortuna_new', [out.address.toJS]),
  'cipherbird_fortuna_add_entropy':
      (
        Pointer<NativeType> h,
        int sourceId,
        Pointer<NativeType> data,
        int len,
      ) => WebEngine.current.callInt('_cbw_cipherbird_fortuna_add_entropy', [
        h.address.toJS,
        sourceId.toJS,
        data.address.toJS,
        len.toJS,
      ]),
  'cipherbird_fortuna_generate':
      (Pointer<NativeType> h, int numBytes, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_fortuna_generate', [
            h.address.toJS,
            numBytes.toJS,
            out.address.toJS,
          ]),
  'cipherbird_fortuna_reseed': (Pointer<NativeType> h) => WebEngine.current
      .callInt('_cbw_cipherbird_fortuna_reseed', [h.address.toJS]),
  'cipherbird_fortuna_reseed_count': (Pointer<NativeType> h) => WebEngine
      .current
      .callU64('_cbw_cipherbird_fortuna_reseed_count', [h.address.toJS]),
  'cipherbird_fortuna_free': (Pointer<NativeType> h) => WebEngine.current
      .callVoid('_cbw_cipherbird_fortuna_free', [h.address.toJS]),
  'cipherbird_keyring_create': (Pointer<NativeType> out) => WebEngine.current
      .callInt('_cbw_cipherbird_keyring_create', [out.address.toJS]),
  'cipherbird_keyring_add_device_slot':
      (Pointer<NativeType> kr, Pointer<NativeType> factorKey, int len) =>
          WebEngine.current.callInt('_cbw_cipherbird_keyring_add_device_slot', [
            kr.address.toJS,
            factorKey.address.toJS,
            len.toJS,
          ]),
};
