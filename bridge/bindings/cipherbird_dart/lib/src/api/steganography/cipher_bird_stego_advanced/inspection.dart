part of '../../../cipher_bird.dart';

/// Keyed, encrypted and diagnostic steganography.
extension CipherBirdStegoInspection on CipherBird {
  /// Inspect a media file's structural validity and true format.
  StegoFileInspection stegoInspect(String path) {
    final p = path.toNativeUtf8();
    try {
      return _out(
        calloc<CipherBirdFileInspection>(),
        (o) => _bind(
          'cipherbird_stego_inspect',
          (l, s) =>
              l.lookupFunction<
                Int32 Function(
                  Pointer<Utf8>,
                  Pointer<CipherBirdFileInspection>,
                ),
                int Function(Pointer<Utf8>, Pointer<CipherBirdFileInspection>)
              >(s),
        )(p, o),
        _inspectionOf,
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
      return _out(
        calloc<CipherBirdHiddenDataReport>(),
        (o) => _bind(
          'cipherbird_stego_detect_hidden',
          (l, s) =>
              l.lookupFunction<
                Int32 Function(
                  Pointer<Utf8>,
                  Pointer<CipherBirdHiddenDataReport>,
                ),
                int Function(Pointer<Utf8>, Pointer<CipherBirdHiddenDataReport>)
              >(s),
        )(p, o),
        _hiddenReportOf,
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
      return _buf(
        (o) => _bind(
          'cipherbird_stego_content_digest',
          (l, s) =>
              l.lookupFunction<
                Int32 Function(Pointer<Utf8>, Pointer<CipherBirdBuffer>),
                int Function(Pointer<Utf8>, Pointer<CipherBirdBuffer>)
              >(s),
        )(p, o),
      );
    } finally {
      calloc.free(p);
    }
  }
}
