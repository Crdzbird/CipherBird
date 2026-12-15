part of '../../../cipher_bird.dart';

/// Reseeding a [Drbg].
extension DrbgReseed on Drbg {
  /// Reseed with fresh [entropy] plus optional [additional] input.
  void reseed(Uint8List entropy, [Uint8List? additional]) {
    final e = _lib._toNative(entropy);
    final add = _toNativeOrNull(additional);
    try {
      _lib._check(
        _lib._bind(
          'cipherbird_drbg_reseed',
          (l, s) =>
              l.lookupFunction<
                Int32 Function(
                  Pointer<Void>,
                  Pointer<Uint8>,
                  Size,
                  Pointer<Uint8>,
                  Size,
                ),
                int Function(
                  Pointer<Void>,
                  Pointer<Uint8>,
                  int,
                  Pointer<Uint8>,
                  int,
                )
              >(s),
        )(_h, e, entropy.length, add, additional?.length ?? 0),
      );
    } finally {
      if (e != nullptr) {
        calloc.free(e);
      }
      if (add != nullptr) {
        calloc.free(add);
      }
    }
  }
}
