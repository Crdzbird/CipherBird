part of '../../cipher_bird.dart';

/// Media entropy on bytes: a photo, a recording or any buffer held in
/// memory as the source, on every platform including the browser. Nothing
/// is written to a file, and the same bytes as a file give the same
/// deterministic keys.
extension CipherBirdEntropyBytes on CipherBird {
  /// [entropyFromFileWithPolicy] on bytes; free the handle with
  /// [entropyFree]. [extension] is ignored and kept for compatibility.
  Pointer<Void> entropyFromBytes(
    Uint8List bytes, {
    bool deterministic = false,
    double minBitsPerByte = 1.0,
    bool requireRct = true,
    String extension = 'bin',
  }) => _withNativeBytes(bytes, (p, n) {
    final err = calloc<Pointer<Utf8>>();
    try {
      final h = _mediaBytes.entropy(
        p,
        n,
        deterministic ? 1 : 0,
        minBitsPerByte,
        requireRct ? 1 : 0,
        err,
      );
      _throwIfError(err.value);
      return h;
    } finally {
      calloc.free(err);
    }
  });

  /// [assessFileHealth] on bytes.
  HealthReport assessHealthOf(
    Uint8List bytes, {
    int maxBytes = 1 << 20,
    double floorBitsPerByte = 1.0,
  }) => _withNativeBytes(
    bytes,
    (p, n) =>
        _healthReportOf(_mediaBytes.health(p, n, maxBytes, floorBitsPerByte)),
  );

  /// [keyFromFile] on bytes: a 32-byte key from any buffer.
  Uint8List keyFromBytes(Uint8List bytes) =>
      _withNativeBytes(bytes, (p, n) => _checkBufResult(_mediaBytes.key(p, n)));

  /// [sealFromFile] on bytes: encrypt [plaintext] with [bytes] as the key.
  Packet sealWithBytes(Uint8List bytes, String plaintext, String aad) =>
      _withNativeBytes(bytes, (p, n) {
        final cpt = plaintext.toNativeUtf8();
        final caad = aad.toNativeUtf8();
        final err = calloc<Pointer<Utf8>>();
        try {
          return _extractPacket(_mediaBytes.seal(p, n, cpt, caad, err), err);
        } finally {
          calloc.free(cpt);
          calloc.free(caad);
          calloc.free(err);
        }
      });

  /// [openFromFile] on bytes.
  Uint8List openWithBytes(Uint8List bytes, Packet packet, String aad) =>
      _withNativeBytes(bytes, (p, n) {
        final caad = aad.toNativeUtf8();
        final cpkt = _packetToNative(packet);
        try {
          return _checkBufResult(_mediaBytes.open(p, n, cpkt, caad));
        } finally {
          calloc.free(caad);
          _freePacketNative(cpkt);
        }
      });
}
