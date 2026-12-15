part of '../web_platform.dart';

final Map<String, Function> _registry37 = {
  'cipherbird_bbs_verify_blind_sign':
      (
        Pointer<NativeType> pk,
        int pkLen,
        Pointer<NativeType> signature,
        int sigLen,
        Pointer<NativeType> header,
        int headerLen,
        Pointer<NativeType> msgs,
        Pointer<NativeType> msgLens,
        int msgCount,
        Pointer<NativeType> committedMsgs,
        Pointer<NativeType> committedLens,
        int committedCount,
        Pointer<NativeType> secretProverBlind,
        int spbLen,
      ) => WebEngine.current.callInt('_cbw_cipherbird_bbs_verify_blind_sign', [
        pk.address.toJS,
        pkLen.toJS,
        signature.address.toJS,
        sigLen.toJS,
        header.address.toJS,
        headerLen.toJS,
        msgs.address.toJS,
        msgLens.address.toJS,
        msgCount.toJS,
        committedMsgs.address.toJS,
        committedLens.address.toJS,
        committedCount.toJS,
        secretProverBlind.address.toJS,
        spbLen.toJS,
      ]),
  'cipherbird_bbs_hash_to_scalar':
      (
        Pointer<NativeType> msg,
        int msgLen,
        Pointer<NativeType> dst,
        int dstLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_bbs_hash_to_scalar', [
        msg.address.toJS,
        msgLen.toJS,
        dst.address.toJS,
        dstLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_bbs_random_scalar': (Pointer<NativeType> out) => WebEngine.current
      .callInt('_cbw_cipherbird_bbs_random_scalar', [out.address.toJS]),
  'cipherbird_oprf_derive_keypair':
      (
        Pointer<NativeType> seed,
        int seedLen,
        Pointer<NativeType> info,
        int infoLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_oprf_derive_keypair', [
        seed.address.toJS,
        seedLen.toJS,
        info.address.toJS,
        infoLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_oprf_blind_free': (Pointer<NativeType> b) => WebEngine.current
      .callVoid('_cbw_cipherbird_oprf_blind_free', [b.address.toJS]),
  'cipherbird_oprf_blind':
      (Pointer<NativeType> input, int inputLen, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_oprf_blind', [
            input.address.toJS,
            inputLen.toJS,
            out.address.toJS,
          ]),
  'cipherbird_oprf_blind_with_scalar':
      (
        Pointer<NativeType> input,
        int inputLen,
        Pointer<NativeType> blind,
        int blindLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_oprf_blind_with_scalar', [
        input.address.toJS,
        inputLen.toJS,
        blind.address.toJS,
        blindLen.toJS,
        out.address.toJS,
      ]),
};
