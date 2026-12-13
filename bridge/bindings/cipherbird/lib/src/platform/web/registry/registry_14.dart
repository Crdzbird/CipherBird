part of '../web_platform.dart';

final Map<String, Function> _registry14 = {
  'cipherbird_sealed_sealer_begin':
      (
        int tier,
        Pointer<NativeType> recipientPublic,
        int rpubLen,
        Pointer<NativeType> senderSecret,
        int ssecLen,
        Pointer<NativeType> purpose,
        int purposeLen,
        Pointer<NativeType> outError,
      ) => Pointer<Void>._(
        WebEngine.current.callInt('_cbw_cipherbird_sealed_sealer_begin', [
          tier.toJS,
          recipientPublic.address.toJS,
          rpubLen.toJS,
          senderSecret.address.toJS,
          ssecLen.toJS,
          purpose.address.toJS,
          purposeLen.toJS,
          outError.address.toJS,
        ]),
      ),
  'cipherbird_sealed_sealer_preamble': (Pointer<NativeType> h) =>
      WebEngine.current.callStruct(
        '_cbw_cipherbird_sealed_sealer_preamble',
        [h.address.toJS],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_sealed_sealer_push':
      (Pointer<NativeType> h, Pointer<NativeType> chunk, int chunkLen) =>
          WebEngine.current.callStruct(
            '_cbw_cipherbird_sealed_sealer_push',
            [h.address.toJS, chunk.address.toJS, chunkLen.toJS],
            CipherBirdBufferResult.size,
            CipherBirdBufferResult._new,
          ),
  'cipherbird_sealed_sealer_finalize':
      (
        Pointer<NativeType> h,
        Pointer<NativeType> lastChunk,
        int lastLen,
        Pointer<NativeType> outTrailer,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_sealed_sealer_finalize',
        [
          h.address.toJS,
          lastChunk.address.toJS,
          lastLen.toJS,
          outTrailer.address.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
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
        Pointer<NativeType> outError,
      ) => Pointer<Void>._(
        WebEngine.current.callInt('_cbw_cipherbird_sealed_opener_begin', [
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
          outError.address.toJS,
        ]),
      ),
};
