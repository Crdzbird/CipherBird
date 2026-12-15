part of '../../../cipher_bird.dart';

extension CipherBirdHpkeExport on CipherBird {
  Uint8List _hpkeExport(
    Pointer<Void> h,
    Uint8List exporterContext,
    int length,
  ) => _withNativeBytes(
    exporterContext,
    (pc, n) => _buf(
      (out) => _bind(
        'cipherbird_hpke_export',
        (l, s) =>
            l.lookupFunction<
              Int32 Function(
                Pointer<Void>,
                Pointer<Uint8>,
                Size,
                Size,
                Pointer<CipherBirdBuffer>,
              ),
              int Function(
                Pointer<Void>,
                Pointer<Uint8>,
                int,
                int,
                Pointer<CipherBirdBuffer>,
              )
            >(s),
      )(h, pc, n, length, out),
    ),
  );
}
