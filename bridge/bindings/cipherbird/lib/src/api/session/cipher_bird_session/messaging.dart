part of '../../../cipher_bird.dart';

/// Session (ratchet) methods on CipherBird.
extension CipherBirdSessionMessaging on CipherBird {
  Uint8List _sessionMsg(
    String symbol,
    Pointer<Void> h,
    Uint8List data,
    Uint8List? aad,
  ) {
    final pd = _toNative(data);
    final pa = (aad != null && aad.isNotEmpty) ? _toNative(aad) : nullptr;
    try {
      return _checkBufResult(
        _bind(
          symbol,
          (l, s) =>
              l.lookupFunction<
                CipherBirdBufferResult Function(
                  Pointer<Void>,
                  Pointer<Uint8>,
                  Size,
                  Pointer<Uint8>,
                  Size,
                ),
                CipherBirdBufferResult Function(
                  Pointer<Void>,
                  Pointer<Uint8>,
                  int,
                  Pointer<Uint8>,
                  int,
                )
              >(s),
        )(h, pd, data.length, pa, aad?.length ?? 0),
      );
    } finally {
      if (pd != nullptr) calloc.free(pd);
      if (pa != nullptr) calloc.free(pa);
    }
  }

  void _sessionFree(Pointer<Void> h) => _bind(
    'cipherbird_session_free',
    (l, s) =>
        l.lookupFunction<
          Void Function(Pointer<Void>),
          void Function(Pointer<Void>)
        >(s),
  )(h);
}
