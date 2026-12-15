part of '../web_platform.dart';

final Map<String, Function> _registry58 = {
  'cipherbird_fips_p256_ecdh':
      (
        Pointer<NativeType> privateKey,
        int skLen,
        Pointer<NativeType> peerPublic,
        int pkLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_fips_p256_ecdh', [
        privateKey.address.toJS,
        skLen.toJS,
        peerPublic.address.toJS,
        pkLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_fips_p256_sign':
      (
        Pointer<NativeType> privateKey,
        int skLen,
        Pointer<NativeType> message,
        int msgLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_fips_p256_sign', [
        privateKey.address.toJS,
        skLen.toJS,
        message.address.toJS,
        msgLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_fips_p256_verify':
      (
        Pointer<NativeType> publicKey,
        int pkLen,
        Pointer<NativeType> message,
        int msgLen,
        Pointer<NativeType> signature,
        int sigLen,
      ) => WebEngine.current.callInt('_cbw_cipherbird_fips_p256_verify', [
        publicKey.address.toJS,
        pkLen.toJS,
        message.address.toJS,
        msgLen.toJS,
        signature.address.toJS,
        sigLen.toJS,
      ]),
  'cipherbird_fips_p256_public_key':
      (Pointer<NativeType> privateKey, int skLen, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_fips_p256_public_key', [
            privateKey.address.toJS,
            skLen.toJS,
            out.address.toJS,
          ]),
  'cipherbird_fips_envelope_create': (Pointer<NativeType> out) => WebEngine
      .current
      .callInt('_cbw_cipherbird_fips_envelope_create', [out.address.toJS]),
  'cipherbird_fips_envelope_deserialise':
      (Pointer<NativeType> blob, int blobLen, Pointer<NativeType> out) =>
          WebEngine.current.callInt(
            '_cbw_cipherbird_fips_envelope_deserialise',
            [blob.address.toJS, blobLen.toJS, out.address.toJS],
          ),
  'cipherbird_fips_envelope_add_passphrase_slot':
      (
        Pointer<NativeType> h,
        Pointer<NativeType> passphrase,
        int len,
        int iterations,
      ) => WebEngine.current.callInt(
        '_cbw_cipherbird_fips_envelope_add_passphrase_slot',
        [h.address.toJS, passphrase.address.toJS, len.toJS, iterations.toJS],
      ),
  'cipherbird_fips_envelope_add_key_slot':
      (Pointer<NativeType> h, Pointer<NativeType> factor, int len) =>
          WebEngine.current.callInt(
            '_cbw_cipherbird_fips_envelope_add_key_slot',
            [h.address.toJS, factor.address.toJS, len.toJS],
          ),
  'cipherbird_fips_envelope_unlock_with_passphrase':
      (
        Pointer<NativeType> h,
        Pointer<NativeType> passphrase,
        int len,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt(
        '_cbw_cipherbird_fips_envelope_unlock_with_passphrase',
        [h.address.toJS, passphrase.address.toJS, len.toJS, out.address.toJS],
      ),
};
