part of '../../cipher_bird.dart';

/// Stego operations.
extension CipherBirdStego on CipherBird {
  /// Embed raw bytes into a media file.
  void stegoEmbed(String coverPath, Uint8List payload, String outputPath) {
    final cc = coverPath.toNativeUtf8();
    final pp = _toNative(payload);
    final co = outputPath.toNativeUtf8();
    try {
      _check(_stego.stegoEmbed(cc, pp, payload.length, co));
    } finally {
      calloc.free(cc);
      if (pp != nullptr) {
        calloc.free(pp);
      }
      calloc.free(co);
    }
  }

  /// Extract raw bytes from a stego media file.
  Uint8List stegoExtract(String stegoPath) {
    final cp = stegoPath.toNativeUtf8();
    try {
      return _buf((o) => _stego.stegoExtract(cp, o));
    } finally {
      calloc.free(cp);
    }
  }

  /// Get the steganographic capacity of a cover file (in bytes). Throws a
  /// [CipherBirdException] when the file cannot be read or is malformed.
  int stegoCapacity(String coverPath) {
    final cp = coverPath.toNativeUtf8();
    try {
      return _size((o) => _stego.stegoCapacity(cp, o));
    } finally {
      calloc.free(cp);
    }
  }
}
