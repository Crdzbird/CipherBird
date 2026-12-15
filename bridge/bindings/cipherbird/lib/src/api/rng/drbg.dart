part of '../../cipher_bird.dart';

/// HMAC-DRBG (NIST SP 800-90A) accumulator.
///
/// Deterministic given the same `(entropy, nonce, personalization)` seed, so it
/// reproduces a stream exactly - useful for test vectors and reproducible
/// derivations. Call [close] when done; the handle holds native memory.
final class Drbg {
  Drbg._(this._lib, this._h);

  final CipherBird _lib;

  Pointer<Void> _h;

  /// Generate [numBytes] (<= 65536) pseudo-random bytes, optionally mixing in
  /// [additional] input for this call only.
  Uint8List generate(int numBytes, [Uint8List? additional]) {
    final add = _toNativeOrNull(additional);
    try {
      final fn = _lib._bind(
        'cipherbird_drbg_generate',
        (l, s) =>
            l.lookupFunction<
              Int32 Function(
                Pointer<Void>,
                Size,
                Pointer<Uint8>,
                Size,
                Pointer<CipherBirdBuffer>,
              ),
              int Function(
                Pointer<Void>,
                int,
                Pointer<Uint8>,
                int,
                Pointer<CipherBirdBuffer>,
              )
            >(s),
      );
      return _lib._buf(
        (out) => fn(_h, numBytes, add, additional?.length ?? 0, out),
      );
    } finally {
      if (add != nullptr) {
        calloc.free(add);
      }
    }
  }

  /// Release the native handle. Idempotent; safe to call more than once.
  void close() {
    if (_h != nullptr) {
      _lib._bind(
        'cipherbird_drbg_free',
        (l, s) =>
            l.lookupFunction<
              Void Function(Pointer<Void>),
              void Function(Pointer<Void>)
            >(s),
      )(_h);
      _h = nullptr;
    }
  }

  Pointer<Uint8> _toNativeOrNull(Uint8List? b) =>
      (b == null || b.isEmpty) ? nullptr : _lib._toNative(b);
}
