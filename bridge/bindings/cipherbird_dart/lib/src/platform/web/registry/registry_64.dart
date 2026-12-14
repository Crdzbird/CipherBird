part of '../web_platform.dart';

final Map<String, Function> _registry64 = {
  'cipherbird_fips_hpke_p256_seal':
      (
        Pointer<NativeType> pkR,
        int pkRLen,
        Pointer<NativeType> info,
        int infoLen,
        Pointer<NativeType> aad,
        int aadLen,
        Pointer<NativeType> pt,
        int ptLen,
        Pointer<NativeType> outEnc,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_fips_hpke_p256_seal',
        [
          pkR.address.toJS,
          pkRLen.toJS,
          info.address.toJS,
          infoLen.toJS,
          aad.address.toJS,
          aadLen.toJS,
          pt.address.toJS,
          ptLen.toJS,
          outEnc.address.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_fips_hpke_p256_open':
      (
        Pointer<NativeType> enc,
        int encLen,
        Pointer<NativeType> skR,
        int skRLen,
        Pointer<NativeType> pkR,
        int pkRLen,
        Pointer<NativeType> info,
        int infoLen,
        Pointer<NativeType> aad,
        int aadLen,
        Pointer<NativeType> ct,
        int ctLen,
      ) => WebEngine.current.callStruct(
        '_cbw_cipherbird_fips_hpke_p256_open',
        [
          enc.address.toJS,
          encLen.toJS,
          skR.address.toJS,
          skRLen.toJS,
          pkR.address.toJS,
          pkRLen.toJS,
          info.address.toJS,
          infoLen.toJS,
          aad.address.toJS,
          aadLen.toJS,
          ct.address.toJS,
          ctLen.toJS,
        ],
        CipherBirdBufferResult.size,
        CipherBirdBufferResult._new,
      ),
  'cipherbird_version': () =>
      Pointer<Utf8>._(WebEngine.current.callInt('_cbw_cipherbird_version', [])),
  'cipherbird_abi_version': () =>
      WebEngine.current.callInt('_cbw_cipherbird_abi_version', []),
  'cipherbird_features': () =>
      WebEngine.current.callInt('_cbw_cipherbird_features', []),
  'cipherbird_zstd_decompress':
      (
        Pointer<NativeType> src,
        int srcLen,
        int maxOutput,
        int flags,
        Pointer<NativeType> out,
      ) => WebEngine.current.callInt('_cbw_cipherbird_zstd_decompress', [
        src.address.toJS,
        srcLen.toJS,
        maxOutput.toJS,
        flags.toJS,
        out.address.toJS,
      ]),
};
