part of '../../../cipher_bird.dart';

/// Sealed-messaging methods on CipherBird (tier 0=Flagship, 1=Fortress).
extension CipherBirdSealedSealerFinish on CipherBird {
  (Uint8List, Uint8List) _sealedSealerFinalize(
    Pointer<Void> h,
    Uint8List? last,
  ) {
    final outTrailer = calloc<CipherBirdBuffer>();
    try {
      final ct = _withNativeBytes(
        last ?? Uint8List(0),
        (pl, n) => _buf(
          (out) => _bind(
            'cipherbird_sealed_sealer_finalize',
            (l, s) =>
                l.lookupFunction<
                  Int32 Function(
                    Pointer<Void>,
                    Pointer<Uint8>,
                    Size,
                    Pointer<CipherBirdBuffer>,
                    Pointer<CipherBirdBuffer>,
                  ),
                  int Function(
                    Pointer<Void>,
                    Pointer<Uint8>,
                    int,
                    Pointer<CipherBirdBuffer>,
                    Pointer<CipherBirdBuffer>,
                  )
                >(s),
          )(h, pl, n, outTrailer, out),
        ),
      );
      return (ct, _copyBuf(outTrailer.ref));
    } finally {
      calloc.free(outTrailer);
    }
  }

  void _sealedSealerFree(Pointer<Void> h) => _bind(
    'cipherbird_sealed_sealer_free',
    (l, s) =>
        l.lookupFunction<
          Void Function(Pointer<Void>),
          void Function(Pointer<Void>)
        >(s),
  )(h);
}
