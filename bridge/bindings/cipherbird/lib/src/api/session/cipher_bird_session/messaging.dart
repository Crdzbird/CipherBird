part of '../../../cipher_bird.dart';

/// Session (ratchet) methods on CipherBird.
extension CipherBirdSessionMessaging on CipherBird {
  Uint8List _sessionMsg(
    String symbol,
    Pointer<Void> h,
    Uint8List data,
    Uint8List? aad,
  ) => _withNativeAll(
    [data, aad ?? Uint8List(0)],
    (p) => _buf(
      (out) => _bind(
        symbol,
        (l, s) =>
            l.lookupFunction<
              Int32 Function(
                Pointer<Void>,
                Pointer<Uint8>,
                Size,
                Pointer<Uint8>,
                Size,
                Pointer<CipherBirdBuffer>,
              ),
              int Function(
                Pointer<Void>,
                Pointer<Uint8>,
                int,
                Pointer<Uint8>,
                int,
                Pointer<CipherBirdBuffer>,
              )
            >(s),
      )(h, p[0], data.length, p[1], aad?.length ?? 0, out),
    ),
  );

  void _sessionFree(Pointer<Void> h) => _bind(
    'cipherbird_session_free',
    (l, s) =>
        l.lookupFunction<
          Void Function(Pointer<Void>),
          void Function(Pointer<Void>)
        >(s),
  )(h);
}
