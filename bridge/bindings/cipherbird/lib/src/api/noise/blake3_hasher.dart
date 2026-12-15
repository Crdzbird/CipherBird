part of '../../cipher_bird.dart';

/// Incremental BLAKE3. The digest equals `blake3()` over the concatenation of
/// every [update]. Not thread-safe; call [close] when done.
final class Blake3Hasher {
  Blake3Hasher._(this._lib, this._h);
  final CipherBird _lib;
  Pointer<Void> _h;

  /// Feed bytes. Throws after [finalize].
  void update(Uint8List data) {
    final p = _lib._toNative(data);
    try {
      _lib._check(
        _lib._bind(
          'cipherbird_blake3_hasher_update',
          (l, s) =>
              l.lookupFunction<
                Int32 Function(Pointer<Void>, Pointer<Uint8>, Size),
                int Function(Pointer<Void>, Pointer<Uint8>, int)
              >(s),
        )(_h, p, data.length),
      );
    } finally {
      if (p != nullptr) {
        calloc.free(p);
      }
    }
  }

  /// Produce the digest; [outLen] 0 means 32 bytes, larger uses extendable
  /// output. The hasher accepts no further updates afterwards.
  Uint8List finalize({int outLen = 0}) {
    final fn = _lib._bind(
      'cipherbird_blake3_hasher_finalize',
      (l, s) =>
          l.lookupFunction<
            Int32 Function(Pointer<Void>, Size, Pointer<CipherBirdBuffer>),
            int Function(Pointer<Void>, int, Pointer<CipherBirdBuffer>)
          >(s),
    );
    return _lib._buf((out) => fn(_h, outLen, out));
  }

  /// Release the native handle. Idempotent.
  void close() {
    if (_h != nullptr) {
      _lib._bind(
        'cipherbird_blake3_hasher_free',
        (l, s) =>
            l.lookupFunction<
              Void Function(Pointer<Void>),
              void Function(Pointer<Void>)
            >(s),
      )(_h);
      _h = nullptr;
    }
  }
}
