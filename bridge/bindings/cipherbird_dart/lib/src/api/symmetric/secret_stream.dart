part of '../../cipher_bird.dart';

/// Symmetric operations.
extension CipherBirdSecretStream on CipherBird {
  /// Streaming encrypt: encrypt chunks of data with ordering.
  /// Returns (header, encryptedChunks). Every chunk is held in memory; for
  /// data that should not be, use [CipherBirdSecretStreamObjects.secretStreamEncryptor].
  (Uint8List header, List<Uint8List> chunks) streamEncrypt(
    Uint8List key,
    List<Uint8List> plaintextChunks,
  ) {
    _streamLength(key, 32, 'the key must be 32 bytes');
    final handle = _withNativeBytes(
      key,
      (pk, _) => _handle((out) => _symmetric.streamEncCreate(pk, out)),
    );
    try {
      final header = _buf((out) => _symmetric.streamEncHeader(handle, out));
      final encChunks = <Uint8List>[];
      for (var i = 0; i < plaintextChunks.length; i++) {
        final tag = i == plaintextChunks.length - 1
            ? SecretStreamTag.finalChunk.value
            : SecretStreamTag.message.value;
        encChunks.add(
          _withNativeBytes(
            plaintextChunks[i],
            (pp, n) => _buf(
              (out) => _symmetric.streamEncPush(handle, pp, n, tag, out),
            ),
          ),
        );
      }
      return (header, encChunks);
    } finally {
      _symmetric.streamEncFree(handle);
    }
  }

  /// Streaming decrypt: decrypt chunks of data. It does not report whether
  /// the last chunk carried the final tag; a reader that must detect a
  /// truncated stream uses [CipherBirdSecretStreamObjects.secretStreamDecryptor].
  List<Uint8List> streamDecrypt(
    Uint8List key,
    Uint8List header,
    List<Uint8List> ciphertextChunks,
  ) {
    _streamLength(key, 32, 'the key must be 32 bytes');
    _streamLength(header, 24, 'the header must be 24 bytes');
    final handle = _withNativeAll([
      key,
      header,
    ], (p) => _handle((out) => _symmetric.streamDecCreate(p[0], p[1], out)));
    final outTag = calloc<Uint8>();
    try {
      return [
        for (final chunk in ciphertextChunks)
          _withNativeBytes(
            chunk,
            (pc, n) => _buf(
              (out) => _symmetric.streamDecPull(handle, pc, n, outTag, out),
            ),
          ),
      ];
    } finally {
      calloc.free(outTag);
      _symmetric.streamDecFree(handle);
    }
  }
}
