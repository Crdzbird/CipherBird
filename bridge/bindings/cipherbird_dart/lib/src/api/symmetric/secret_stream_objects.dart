part of '../../cipher_bird.dart';

/// Incremental SecretStream: an encryptor and a decryptor that take one
/// chunk at a time, so a recording of any size passes through in constant
/// memory. [CipherBirdSecretStream.streamEncrypt] is the same stream with
/// every chunk in one list.
extension CipherBirdSecretStreamObjects on CipherBird {
  /// Bytes of a SecretStream key.
  static const int keyBytes = 32;

  /// Bytes of the header an encryptor emits and a decryptor needs.
  static const int headerBytes = 24;

  /// Bytes a chunk grows by when encrypted.
  static const int chunkOverhead = 17;

  /// A new stream under a 32-byte [key]. The native copy of the key is wiped
  /// as soon as the stream state is derived from it.
  SecretStreamEncryptor secretStreamEncryptor(Uint8List key) {
    _streamLength(key, keyBytes, 'the key must be 32 bytes');
    final handle = _withNativeBytes(
      key,
      (pk, _) => _streamHandle(
        (out) => _symmetric.streamEncCreate(pk, out),
        SecretStreamError.internal,
      ),
    );
    try {
      final header = _streamBuf(
        (out) => _symmetric.streamEncHeader(handle, out),
        SecretStreamError.internal,
      );
      return SecretStreamEncryptor._(this, handle, header);
    } on SecretStreamException {
      _symmetric.streamEncFree(handle);
      rethrow;
    }
  }

  /// A reader for the stream that began with [header], under the same
  /// 32-byte [key].
  SecretStreamDecryptor secretStreamDecryptor(Uint8List key, Uint8List header) {
    _streamLength(key, keyBytes, 'the key must be 32 bytes');
    _streamLength(header, headerBytes, 'the header must be 24 bytes');
    final handle = _withNativeAll(
      [key, header],
      (p) => _streamHandle(
        (out) => _symmetric.streamDecCreate(p[0], p[1], out),
        SecretStreamError.internal,
      ),
    );
    return SecretStreamDecryptor._(this, handle);
  }
}

extension _SymmetricStreamHandle on CipherBird {
  /// The handle a SecretStream constructor writes to its `H* out`; a failed
  /// status throws a [SecretStreamException] of kind [error] that carries
  /// the engine failure as its cause.
  Pointer<Void> _streamHandle(
    int Function(Pointer<Pointer<Void>> out) call,
    SecretStreamError error,
  ) {
    try {
      return _handle(call);
    } on CipherBirdException catch (e) {
      throw SecretStreamException(error, e.message, e);
    }
  }
}
