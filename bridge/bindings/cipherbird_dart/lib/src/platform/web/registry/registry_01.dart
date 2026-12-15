part of '../web_platform.dart';

final Map<String, Function> _registry01 = {
  'cipherbird_buffer_free': (Pointer<NativeType> buf) => WebEngine.current
      .callVoid('_cbw_cipherbird_buffer_free', [buf.address.toJS]),
  'cipherbird_last_error': () => Pointer<Utf8>._(
    WebEngine.current.callInt('_cbw_cipherbird_last_error', []),
  ),
  'cipherbird_status_name': (int status) => Pointer<Utf8>._(
    WebEngine.current.callInt('_cbw_cipherbird_status_name', [status.toJS]),
  ),
  'cipherbird_keypair_free': (Pointer<NativeType> kp) => WebEngine.current
      .callVoid('_cbw_cipherbird_keypair_free', [kp.address.toJS]),
  'cipherbird_bundle_free': (Pointer<NativeType> b) => WebEngine.current
      .callVoid('_cbw_cipherbird_bundle_free', [b.address.toJS]),
  'cipherbird_packet_free': (Pointer<NativeType> p) => WebEngine.current
      .callVoid('_cbw_cipherbird_packet_free', [p.address.toJS]),
  'cipherbird_derived_keys_free': (Pointer<NativeType> dk) => WebEngine.current
      .callVoid('_cbw_cipherbird_derived_keys_free', [dk.address.toJS]),
  'cipherbird_entropy_info_free': (Pointer<NativeType> info) => WebEngine
      .current
      .callVoid('_cbw_cipherbird_entropy_info_free', [info.address.toJS]),
  'cipherbird_init': () =>
      WebEngine.current.callInt('_cbw_cipherbird_init', []),
  'cipherbird_random_bytes': (int n, Pointer<NativeType> out) => WebEngine
      .current
      .callInt('_cbw_cipherbird_random_bytes', [n.toJS, out.address.toJS]),
  'cipherbird_secure_equal':
      (Pointer<NativeType> a, int aLen, Pointer<NativeType> b, int bLen) =>
          WebEngine.current.callInt('_cbw_cipherbird_secure_equal', [
            a.address.toJS,
            aLen.toJS,
            b.address.toJS,
            bLen.toJS,
          ]),
  'cipherbird_blake2b':
      (
        Pointer<NativeType> msg,
        int msgLen,
        Pointer<NativeType> key,
        int keyLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_blake2b', [
        msg.address.toJS,
        msgLen.toJS,
        key.address.toJS,
        keyLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_blake2b_keyed':
      (
        Pointer<NativeType> msg,
        int msgLen,
        Pointer<NativeType> key,
        int keyLen,
        int outLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_blake2b_keyed', [
        msg.address.toJS,
        msgLen.toJS,
        key.address.toJS,
        keyLen.toJS,
        outLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_sha256':
      (Pointer<NativeType> msg, int msgLen, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_sha256', [
            msg.address.toJS,
            msgLen.toJS,
            out.address.toJS,
          ]),
  'cipherbird_sha512':
      (Pointer<NativeType> msg, int msgLen, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_sha512', [
            msg.address.toJS,
            msgLen.toJS,
            out.address.toJS,
          ]),
  'cipherbird_hmac_sha512':
      (
        Pointer<NativeType> msg,
        int msgLen,
        Pointer<NativeType> key,
        int keyLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_hmac_sha512', [
        msg.address.toJS,
        msgLen.toJS,
        key.address.toJS,
        keyLen.toJS,
        out.address.toJS,
      ]),
};
