part of '../web_platform.dart';

final Map<String, Function> _registry56 = {
  'cipherbird_fips_p256_ecdh':
      (
        Pointer<NativeType> privateKey,
        int skLen,
        Pointer<NativeType> peerPublic,
        int pkLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_fips_p256_ecdh',
        [
          privateKey.address.toJS,
          skLen.toJS,
          peerPublic.address.toJS,
          pkLen.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_fips_p256_sign':
      (
        Pointer<NativeType> privateKey,
        int skLen,
        Pointer<NativeType> message,
        int msgLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_fips_p256_sign',
        [
          privateKey.address.toJS,
          skLen.toJS,
          message.address.toJS,
          msgLen.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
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
      (Pointer<NativeType> privateKey, int skLen) =>
          WebEngine.current.callStruct(
            '_cbw_cipherbird_fips_p256_public_key',
            [privateKey.address.toJS, skLen.toJS],
            CipherBirdBufferResult.size,
            CipherBirdBufferResult._new,
          ),
  'cipherbird_fips_envelope_create': (Pointer<NativeType> outError) =>
      Pointer<Void>._(
        WebEngine.current.callInt('_cbw_cipherbird_fips_envelope_create', [
          outError.address.toJS,
        ]),
      ),
  'cipherbird_fips_envelope_deserialise':
      (Pointer<NativeType> blob, int blobLen, Pointer<NativeType> outError) =>
          Pointer<Void>._(
            WebEngine.current.callInt(
              '_cbw_cipherbird_fips_envelope_deserialise',
              [blob.address.toJS, blobLen.toJS, outError.address.toJS],
            ),
          ),
  'cipherbird_fips_envelope_add_passphrase_slot':
      (
        Pointer<NativeType> h,
        Pointer<NativeType> passphrase,
        int len,
        int iterations,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_fips_envelope_add_passphrase_slot',
        [h.address.toJS, passphrase.address.toJS, len.toJS, iterations.toJS],
        CipherBirdResult.size,
        CipherBirdResult._new,
      ),
};
