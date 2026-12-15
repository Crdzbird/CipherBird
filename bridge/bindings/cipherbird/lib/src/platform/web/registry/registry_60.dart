part of '../web_platform.dart';

final Map<String, Function> _registry60 = {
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
