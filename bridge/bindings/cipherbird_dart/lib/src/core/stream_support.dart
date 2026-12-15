part of '../cipher_bird.dart';

/// What the SecretStream objects share: argument and state checks, typed
/// errors for engine results, and the finalizers of their native handles.
extension _StreamSupport on CipherBird {
  static final Map<CipherBird, Map<String, HandleFinalizer>> _finalizers =
      Map.identity();

  HandleFinalizer _handleFinalizer(String freeSymbol) =>
      (_finalizers[this] ??= {})[freeSymbol] ??= HandleFinalizer(
        _lib,
        freeSymbol,
      );

  void _streamLength(Uint8List bytes, int length, String message) {
    if (bytes.length != length) {
      throw SecretStreamException(SecretStreamError.argument, message);
    }
  }

  void _streamUsable(Pointer<Void> handle, bool finished) {
    if (handle == nullptr) {
      throw const SecretStreamException(SecretStreamError.closed);
    }
    if (finished) {
      throw const SecretStreamException(SecretStreamError.finished);
    }
  }

  /// The bytes a SecretStream call writes to its `CryptoBuffer* out`; a
  /// failed status throws a [SecretStreamException] of kind [error] that
  /// carries the engine failure as its cause.
  Uint8List _streamBuf(
    int Function(Pointer<CipherBirdBuffer> out) call,
    SecretStreamError error,
  ) {
    try {
      return _buf(call);
    } on CipherBirdException catch (e) {
      throw SecretStreamException(error, e.message, e);
    }
  }
}
