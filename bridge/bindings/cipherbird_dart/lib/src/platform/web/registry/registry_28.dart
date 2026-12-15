part of '../web_platform.dart';

final Map<String, Function> _registry28 = {
  'cipherbird_frost_keygen_free': (Pointer<NativeType> kg) => WebEngine.current
      .callVoid('_cbw_cipherbird_frost_keygen_free', [kg.address.toJS]),
  'cipherbird_frost_commit_free': (Pointer<NativeType> c) => WebEngine.current
      .callVoid('_cbw_cipherbird_frost_commit_free', [c.address.toJS]),
  'cipherbird_frost_keygen': (int n, int t, Pointer<NativeType> out) =>
      WebEngine.current.callInt('_cbw_cipherbird_frost_keygen', [
        n.toJS,
        t.toJS,
        out.address.toJS,
      ]),
  'cipherbird_frost_commit':
      (
        Pointer<NativeType> shareSecret,
        int skLen,
        int identifier,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_frost_commit', [
        shareSecret.address.toJS,
        skLen.toJS,
        identifier.toJS,
        out.address.toJS,
      ]),
  'cipherbird_frost_commit_with_nonces':
      (
        int identifier,
        Pointer<NativeType> hidingNonce,
        int hnLen,
        Pointer<NativeType> bindingNonce,
        int bnLen,
        Pointer<NativeType> out,
      ) => WebEngine.current
          .callInt('_cbw_cipherbird_frost_commit_with_nonces', [
            identifier.toJS,
            hidingNonce.address.toJS,
            hnLen.toJS,
            bindingNonce.address.toJS,
            bnLen.toJS,
            out.address.toJS,
          ]),
  'cipherbird_frost_sign':
      (
        int identifier,
        Pointer<NativeType> shareSecret,
        int skLen,
        Pointer<NativeType> groupPublicKey,
        int gpkLen,
        Pointer<NativeType> hidingNonce,
        int hnLen,
        Pointer<NativeType> bindingNonce,
        int bnLen,
        Pointer<NativeType> msg,
        int msgLen,
        Pointer<NativeType> ids,
        Pointer<NativeType> hidingCommits,
        Pointer<NativeType> bindingCommits,
        int count,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_frost_sign', [
        identifier.toJS,
        shareSecret.address.toJS,
        skLen.toJS,
        groupPublicKey.address.toJS,
        gpkLen.toJS,
        hidingNonce.address.toJS,
        hnLen.toJS,
        bindingNonce.address.toJS,
        bnLen.toJS,
        msg.address.toJS,
        msgLen.toJS,
        ids.address.toJS,
        hidingCommits.address.toJS,
        bindingCommits.address.toJS,
        count.toJS,
        out.address.toJS,
      ]),
};
