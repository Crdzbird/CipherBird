part of '../web_platform.dart';

final Map<String, Function> _registry40 = {
  'cipherbird_opaque_client_finish':
      (
        Pointer<NativeType> clientState,
        int csLen,
        Pointer<NativeType> ke2,
        int ke2Len,
        Pointer<NativeType> context,
        int contextLen,
        Pointer<NativeType> serverIdentity,
        int sidLen,
        Pointer<NativeType> clientIdentity,
        int cidLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_opaque_client_finish', [
        clientState.address.toJS,
        csLen.toJS,
        ke2.address.toJS,
        ke2Len.toJS,
        context.address.toJS,
        contextLen.toJS,
        serverIdentity.address.toJS,
        sidLen.toJS,
        clientIdentity.address.toJS,
        cidLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_opaque_server_finish':
      (
        Pointer<NativeType> serverState,
        int ssLen,
        Pointer<NativeType> ke3,
        int ke3Len,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_opaque_server_finish', [
        serverState.address.toJS,
        ssLen.toJS,
        ke3.address.toJS,
        ke3Len.toJS,
        out.address.toJS,
      ]),
  'cipherbird_keccak256':
      (Pointer<NativeType> msg, int msgLen, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_keccak256', [
            msg.address.toJS,
            msgLen.toJS,
            out.address.toJS,
          ]),
  'cipherbird_ripemd160':
      (Pointer<NativeType> msg, int msgLen, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_ripemd160', [
            msg.address.toJS,
            msgLen.toJS,
            out.address.toJS,
          ]),
  'cipherbird_secp256k1_keygen': (Pointer<NativeType> out) => WebEngine.current
      .callInt('_cbw_cipherbird_secp256k1_keygen', [out.address.toJS]),
  'cipherbird_secp256k1_pubkey':
      (
        Pointer<NativeType> secretKey,
        int skLen,
        int compressed,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_secp256k1_pubkey', [
        secretKey.address.toJS,
        skLen.toJS,
        compressed.toJS,
        out.address.toJS,
      ]),
  'cipherbird_secp256k1_sign':
      (
        Pointer<NativeType> digest32,
        Pointer<NativeType> secretKey,
        int skLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_secp256k1_sign', [
        digest32.address.toJS,
        secretKey.address.toJS,
        skLen.toJS,
        out.address.toJS,
      ]),
};
