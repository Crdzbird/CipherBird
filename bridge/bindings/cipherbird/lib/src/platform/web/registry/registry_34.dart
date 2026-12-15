part of '../web_platform.dart';

final Map<String, Function> _registry34 = {
  'cipherbird_bbs_blind_sign_with_nym':
      (
        Pointer<NativeType> sk,
        int skLen,
        Pointer<NativeType> pk,
        int pkLen,
        Pointer<NativeType> commitmentWithProof,
        int commitLen,
        Pointer<NativeType> header,
        int headerLen,
        Pointer<NativeType> msgs,
        Pointer<NativeType> msgLens,
        int msgCount,
        Pointer<NativeType> signerNymEntropy,
        int entropyLen,
        int lengthNymVector,
        Pointer<NativeType> out,
      ) =>
          WebEngine.current.callInt('_cbw_cipherbird_bbs_blind_sign_with_nym', [
            sk.address.toJS,
            skLen.toJS,
            pk.address.toJS,
            pkLen.toJS,
            commitmentWithProof.address.toJS,
            commitLen.toJS,
            header.address.toJS,
            headerLen.toJS,
            msgs.address.toJS,
            msgLens.address.toJS,
            msgCount.toJS,
            signerNymEntropy.address.toJS,
            entropyLen.toJS,
            (lengthNymVector % 4294967296).toJS,
            (lengthNymVector ~/ 4294967296).toJS,
            out.address.toJS,
          ]),
  'cipherbird_bbs_finalize_nym_secrets':
      (
        Pointer<NativeType> proverNyms,
        Pointer<NativeType> nymLens,
        int nymCount,
        Pointer<NativeType> signerNymEntropy,
        int entropyLen,
        Pointer<NativeType> out,
      ) => WebEngine.current
          .callInt('_cbw_cipherbird_bbs_finalize_nym_secrets', [
            proverNyms.address.toJS,
            nymLens.address.toJS,
            nymCount.toJS,
            signerNymEntropy.address.toJS,
            entropyLen.toJS,
            out.address.toJS,
          ]),
  'cipherbird_bbs_calculate_pseudonym':
      (
        Pointer<NativeType> contextId,
        int ctxLen,
        Pointer<NativeType> nymSecrets,
        Pointer<NativeType> nymLens,
        int nymCount,
        Pointer<NativeType> out,
      ) =>
          WebEngine.current.callInt('_cbw_cipherbird_bbs_calculate_pseudonym', [
            contextId.address.toJS,
            ctxLen.toJS,
            nymSecrets.address.toJS,
            nymLens.address.toJS,
            nymCount.toJS,
            out.address.toJS,
          ]),
};
