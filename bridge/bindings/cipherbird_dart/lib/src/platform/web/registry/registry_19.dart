part of '../web_platform.dart';

final Map<String, Function> _registry19 = {
  'cipherbird_entropy_from_file_deterministic':
      (Pointer<NativeType> path, Pointer<NativeType> out) =>
          WebEngine.current.callInt(
            '_cbw_cipherbird_entropy_from_file_deterministic',
            [path.address.toJS, out.address.toJS],
          ),
  'cipherbird_entropy_from_file_with_policy':
      (
        Pointer<NativeType> path,
        int deterministic,
        double minBitsPerByte,
        int requireRct,
        Pointer<NativeType> out,
      ) => WebEngine.current
          .callInt('_cbw_cipherbird_entropy_from_file_with_policy', [
            path.address.toJS,
            deterministic.toJS,
            minBitsPerByte.toJS,
            requireRct.toJS,
            out.address.toJS,
          ]),
  'cipherbird_entropy_from_files':
      (Pointer<NativeType> paths, int count, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_entropy_from_files', [
            paths.address.toJS,
            count.toJS,
            out.address.toJS,
          ]),
  'cipherbird_entropy_from_files_deterministic':
      (Pointer<NativeType> paths, int count, Pointer<NativeType> out) =>
          WebEngine.current.callInt(
            '_cbw_cipherbird_entropy_from_files_deterministic',
            [paths.address.toJS, count.toJS, out.address.toJS],
          ),
  'cipherbird_entropy_derive_all':
      (Pointer<NativeType> h, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_entropy_derive_all', [
            h.address.toJS,
            out.address.toJS,
          ]),
  'cipherbird_entropy_symmetric_key':
      (Pointer<NativeType> h, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_entropy_symmetric_key', [
            h.address.toJS,
            out.address.toJS,
          ]),
  'cipherbird_entropy_raw': (Pointer<NativeType> h, Pointer<NativeType> out) =>
      WebEngine.current.callInt('_cbw_cipherbird_entropy_raw', [
        h.address.toJS,
        out.address.toJS,
      ]),
  'cipherbird_entropy_boost':
      (Pointer<NativeType> h, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_entropy_boost', [
            h.address.toJS,
            out.address.toJS,
          ]),
  'cipherbird_entropy_info': (Pointer<NativeType> h, Pointer<NativeType> out) =>
      WebEngine.current.callInt('_cbw_cipherbird_entropy_info', [
        h.address.toJS,
        out.address.toJS,
      ]),
  'cipherbird_entropy_asym_bundle':
      (Pointer<NativeType> h, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_entropy_asym_bundle', [
            h.address.toJS,
            out.address.toJS,
          ]),
  'cipherbird_entropy_refresh': (Pointer<NativeType> h) => WebEngine.current
      .callInt('_cbw_cipherbird_entropy_refresh', [h.address.toJS]),
  'cipherbird_entropy_free': (Pointer<NativeType> h) => WebEngine.current
      .callVoid('_cbw_cipherbird_entropy_free', [h.address.toJS]),
  'cipherbird_key_from_file':
      (Pointer<NativeType> path, Pointer<NativeType> out) =>
          WebEngine.current.callInt('_cbw_cipherbird_key_from_file', [
            path.address.toJS,
            out.address.toJS,
          ]),
};
