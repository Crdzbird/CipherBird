part of '../../cipher_bird.dart';

/// Composed seal/open operations on CipherBird.
extension CipherBirdComposedPhysicalOpen on CipherBird {
  /// Recover a [physicalSeal]ed message. Requires the same key media file and
  /// the same [aad].
  Uint8List physicalOpen({
    required String keyMediaPath,
    required String stegoPath,
    Uint8List? aad,
  }) {
    final km = keyMediaPath.toNativeUtf8();
    final a = (aad == null || aad.isEmpty) ? nullptr : _toNative(aad);
    final sp = stegoPath.toNativeUtf8();
    try {
      return _buf(
        (o) => _bind(
          'cipherbird_physical_open',
          (l, s) =>
              l.lookupFunction<
                Int32 Function(
                  Pointer<Utf8>,
                  Pointer<Uint8>,
                  Size,
                  Pointer<Utf8>,
                  Pointer<CipherBirdBuffer>,
                ),
                int Function(
                  Pointer<Utf8>,
                  Pointer<Uint8>,
                  int,
                  Pointer<Utf8>,
                  Pointer<CipherBirdBuffer>,
                )
              >(s),
        )(km, a, aad?.length ?? 0, sp, o),
      );
    } finally {
      calloc.free(km);
      if (a != nullptr) {
        calloc.free(a);
      }
      calloc.free(sp);
    }
  }
}
