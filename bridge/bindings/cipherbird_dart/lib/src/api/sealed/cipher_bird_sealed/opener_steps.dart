part of '../../../cipher_bird.dart';

/// Sealed-messaging methods on CipherBird (tier 0=Flagship, 1=Fortress).
extension CipherBirdSealedOpenerSteps on CipherBird {
  (Uint8List, bool) _sealedOpenerPull(Pointer<Void> h, Uint8List ct) {
    final pc = _toNative(ct);
    final outFinal = calloc<Int32>();
    try {
      final pt = _checkBufResult(
        _bind(
          'cipherbird_sealed_opener_pull',
          (l, s) =>
              l.lookupFunction<
                CipherBirdBufferResult Function(
                  Pointer<Void>,
                  Pointer<Uint8>,
                  Size,
                  Pointer<Int32>,
                ),
                CipherBirdBufferResult Function(
                  Pointer<Void>,
                  Pointer<Uint8>,
                  int,
                  Pointer<Int32>,
                )
              >(s),
        )(h, pc, ct.length, outFinal),
      );
      return (pt, outFinal.value == 1);
    } finally {
      if (pc != nullptr) calloc.free(pc);
      calloc.free(outFinal);
    }
  }

  void _sealedOpenerFinalize(Pointer<Void> h, Uint8List trailer) {
    final pt = _toNative(trailer);
    try {
      _checkBufResult(
        _bind(
          'cipherbird_sealed_opener_finalize',
          (l, s) =>
              l.lookupFunction<
                CipherBirdBufferResult Function(
                  Pointer<Void>,
                  Pointer<Uint8>,
                  Size,
                ),
                CipherBirdBufferResult Function(
                  Pointer<Void>,
                  Pointer<Uint8>,
                  int,
                )
              >(s),
        )(h, pt, trailer.length),
      );
    } finally {
      if (pt != nullptr) calloc.free(pt);
    }
  }

  void _sealedOpenerFree(Pointer<Void> h) => _bind(
    'cipherbird_sealed_opener_free',
    (l, s) =>
        l.lookupFunction<
          Void Function(Pointer<Void>),
          void Function(Pointer<Void>)
        >(s),
  )(h);
}
