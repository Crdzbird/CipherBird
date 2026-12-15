part of '../web_platform.dart';

final Map<String, Function> _registry14 = {
  'cipherbird_sealed_sealer_finalize':
      (
        Pointer<NativeType> h,
        Pointer<NativeType> lastChunk,
        int lastLen,
        Pointer<NativeType> outTrailer,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_sealed_sealer_finalize', [
        h.address.toJS,
        lastChunk.address.toJS,
        lastLen.toJS,
        outTrailer.address.toJS,
        out.address.toJS,
      ]),
  'cipherbird_sealed_sealer_free': (Pointer<NativeType> h) => WebEngine.current
      .callVoid('_cbw_cipherbird_sealed_sealer_free', [h.address.toJS]),
  'cipherbird_sealed_opener_begin':
      (
        int tier,
        Pointer<NativeType> preamble,
        int preLen,
        Pointer<NativeType> recipientSecret,
        int rsecLen,
        Pointer<NativeType> recipientPublic,
        int rpubLen,
        Pointer<NativeType> senderPublic,
        int spubLen,
        Pointer<NativeType> purpose,
        int purposeLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_sealed_opener_begin', [
        tier.toJS,
        preamble.address.toJS,
        preLen.toJS,
        recipientSecret.address.toJS,
        rsecLen.toJS,
        recipientPublic.address.toJS,
        rpubLen.toJS,
        senderPublic.address.toJS,
        spubLen.toJS,
        purpose.address.toJS,
        purposeLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_sealed_opener_pull':
      (
        Pointer<NativeType> h,
        Pointer<NativeType> ct,
        int ctLen,
        Pointer<NativeType> outFinal,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_sealed_opener_pull', [
        h.address.toJS,
        ct.address.toJS,
        ctLen.toJS,
        outFinal.address.toJS,
        out.address.toJS,
      ]),
  'cipherbird_sealed_opener_finalize':
      (
        Pointer<NativeType> h,
        Pointer<NativeType> trailer,
        int trailerLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_sealed_opener_finalize', [
        h.address.toJS,
        trailer.address.toJS,
        trailerLen.toJS,
        out.address.toJS,
      ]),
  'cipherbird_sealed_opener_free': (Pointer<NativeType> h) => WebEngine.current
      .callVoid('_cbw_cipherbird_sealed_opener_free', [h.address.toJS]),
  'cipherbird_aes256gcm_encrypt':
      (
        Pointer<NativeType> plaintext,
        int ptLen,
        Pointer<NativeType> key,
        int keyLen,
        Pointer<NativeType> aad,
        int aadLen,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_aes256gcm_encrypt', [
        plaintext.address.toJS,
        ptLen.toJS,
        key.address.toJS,
        keyLen.toJS,
        aad.address.toJS,
        aadLen.toJS,
        out.address.toJS,
      ]),
};
