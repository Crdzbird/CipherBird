part of '../web_platform.dart';

final Map<String, Function> _registry34 = {
  'cipherbird_hpke_export':
      (
        Pointer<NativeType> h,
        Pointer<NativeType> exporterContext,
        int ctxLen,
        int length,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_hpke_export',
        [
          h.address.toJS,
          exporterContext.address.toJS,
          ctxLen.toJS,
          length.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_hpke_context_free': (Pointer<NativeType> h) => WebEngine.current
      .callVoid('_cbw_cipherbird_hpke_context_free', [h.address.toJS]),
  'cipherbird_ecvrf_keygen': () => WebEngine.current.callStruct(
    '_cbw_cipherbird_ecvrf_keygen',
    [],
    CipherBirdKeyPair.size,
    CipherBirdKeyPair._new,
  ),
  'cipherbird_ecvrf_public_key': (Pointer<NativeType> sk, int skLen) =>
      WebEngine.current.callStruct(
        '_cbw_cipherbird_ecvrf_public_key',
        [sk.address.toJS, skLen.toJS],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_ecvrf_prove':
      (
        Pointer<NativeType> sk,
        int skLen,
        Pointer<NativeType> alpha,
        int alphaLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_ecvrf_prove',
        [sk.address.toJS, skLen.toJS, alpha.address.toJS, alphaLen.toJS],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_ecvrf_proof_to_hash': (Pointer<NativeType> pi, int piLen) =>
      WebEngine.current.callStruct(
        '_cbw_cipherbird_ecvrf_proof_to_hash',
        [pi.address.toJS, piLen.toJS],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_ecvrf_verify':
      (
        Pointer<NativeType> pk,
        int pkLen,
        Pointer<NativeType> alpha,
        int alphaLen,
        Pointer<NativeType> pi,
        int piLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_ecvrf_verify',
        [
          pk.address.toJS,
          pkLen.toJS,
          alpha.address.toJS,
          alphaLen.toJS,
          pi.address.toJS,
          piLen.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_bbs_keygen':
      (
        Pointer<NativeType> keyMaterial,
        int kmLen,
        Pointer<NativeType> keyInfo,
        int kiLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_bbs_keygen',
        [
          keyMaterial.address.toJS,
          kmLen.toJS,
          keyInfo.address.toJS,
          kiLen.toJS,
        ],
        CipherBirdKeyPair.size,
        CipherBirdKeyPair._new,
      ),
};
