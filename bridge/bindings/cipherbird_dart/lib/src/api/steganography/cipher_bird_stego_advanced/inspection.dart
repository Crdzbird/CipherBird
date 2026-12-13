part of '../../../cipher_bird.dart';

/// Keyed, encrypted and diagnostic steganography.
extension CipherBirdStegoInspection on CipherBird {
  /// Inspect a media file's structural validity and true format.
  StegoFileInspection stegoInspect(String path) {
    final p = path.toNativeUtf8();
    try {
      return _inspectionOf(
        _bind(
          'cipherbird_stego_inspect',
          (l, s) =>
              l.lookupFunction<
                CipherBirdFileInspection Function(Pointer<Utf8>),
                CipherBirdFileInspection Function(Pointer<Utf8>)
              >(s),
        )(p),
      );
    } finally {
      calloc.free(p);
    }
  }

  /// Probe [path] for hidden data.
  ///
  /// A positive [StegoHiddenDataReport.cipherbirdPayload] is conclusive; the
  /// statistical fields are heuristics that can suggest embedding but can never
  /// establish its absence.
  StegoHiddenDataReport stegoDetectHidden(String path) {
    final p = path.toNativeUtf8();
    try {
      return _hiddenReportOf(
        _bind(
          'cipherbird_stego_detect_hidden',
          (l, s) =>
              l.lookupFunction<
                CipherBirdHiddenDataReport Function(Pointer<Utf8>),
                CipherBirdHiddenDataReport Function(Pointer<Utf8>)
              >(s),
        )(p),
      );
    } finally {
      calloc.free(p);
    }
  }

  /// Digest of a carrier's *decoded content* rather than its file bytes.
  ///
  /// Stable across re-encodings that preserve the samples/pixels, so it
  /// identifies the underlying media even when the container changes.
  Uint8List stegoContentDigest(String path) {
    final p = path.toNativeUtf8();
    try {
      return _checkBufResult(
        _bind(
          'cipherbird_stego_content_digest',
          (l, s) =>
              l.lookupFunction<
                CipherBirdBufferResult Function(Pointer<Utf8>),
                CipherBirdBufferResult Function(Pointer<Utf8>)
              >(s),
        )(p),
      );
    } finally {
      calloc.free(p);
    }
  }
}
