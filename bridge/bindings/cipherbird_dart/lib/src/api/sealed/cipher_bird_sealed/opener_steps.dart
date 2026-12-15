part of '../../../cipher_bird.dart';

/// Sealed-messaging methods on CipherBird (tier 0=Flagship, 1=Fortress).
extension CipherBirdSealedOpenerSteps on CipherBird {
  (Uint8List, bool) _sealedOpenerPull(Pointer<Void> h, Uint8List ct) {
    final outFinal = calloc<Int32>();
    try {
      final pt = _withNativeBytes(
        ct,
        (pc, n) => _buf(
          (out) => _bind(
            'cipherbird_sealed_opener_pull',
            (l, s) =>
                l.lookupFunction<
                  Int32 Function(
                    Pointer<Void>,
                    Pointer<Uint8>,
                    Size,
                    Pointer<Int32>,
                    Pointer<CipherBirdBuffer>,
                  ),
                  int Function(
                    Pointer<Void>,
                    Pointer<Uint8>,
                    int,
                    Pointer<Int32>,
                    Pointer<CipherBirdBuffer>,
                  )
                >(s),
          )(h, pc, n, outFinal, out),
        ),
      );
      return (pt, outFinal.value == 1);
    } finally {
      calloc.free(outFinal);
    }
  }

  void _sealedOpenerFinalize(Pointer<Void> h, Uint8List trailer) =>
      _withNativeBytes(
        trailer,
        (pt, n) => _buf(
          (out) => _bind(
            'cipherbird_sealed_opener_finalize',
            (l, s) =>
                l.lookupFunction<
                  Int32 Function(
                    Pointer<Void>,
                    Pointer<Uint8>,
                    Size,
                    Pointer<CipherBirdBuffer>,
                  ),
                  int Function(
                    Pointer<Void>,
                    Pointer<Uint8>,
                    int,
                    Pointer<CipherBirdBuffer>,
                  )
                >(s),
          )(h, pt, n, out),
        ),
      );

  void _sealedOpenerFree(Pointer<Void> h) => _bind(
    'cipherbird_sealed_opener_free',
    (l, s) =>
        l.lookupFunction<
          Void Function(Pointer<Void>),
          void Function(Pointer<Void>)
        >(s),
  )(h);
}
