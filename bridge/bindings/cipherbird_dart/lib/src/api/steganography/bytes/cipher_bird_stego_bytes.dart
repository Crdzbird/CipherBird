part of '../../../cipher_bird.dart';

/// Steganography on bytes instead of files. The engine reads the carrier
/// from memory and returns the carrier it writes, so neither the cover, the
/// payload nor the result reaches the disk. The format names the carrier's
/// container.
extension CipherBirdStegoBytes on CipherBird {
  /// Embed [payload] into [cover] and return the carrier bytes.
  Uint8List stegoEmbedBytes(
    Uint8List cover,
    MediaFormat format,
    Uint8List payload,
  ) => _withNativeBytes(
    cover,
    (c, cn) => _withNativeBytes(
      payload,
      (p, pn) => _buf((o) => _stegoBytes.embed(c, cn, format.value, p, pn, o)),
    ),
  );

  /// Extract the payload hidden in [stego].
  Uint8List stegoExtractBytes(Uint8List stego, MediaFormat format) =>
      _withNativeBytes(
        stego,
        (s, n) => _buf((o) => _stegoBytes.extract(s, n, format.value, o)),
      );

  /// The payload capacity of [cover] in bytes. Throws a
  /// [CipherBirdException] when [cover] is truncated or malformed.
  int stegoCapacityOf(Uint8List cover, MediaFormat format) => _withNativeBytes(
    cover,
    (c, n) => _size((o) => _stegoBytes.capacity(c, n, format.value, o)),
  );

  /// Structural validity and true format of [bytes].
  StegoFileInspection stegoInspectBytes(Uint8List bytes, MediaFormat format) =>
      _withNativeBytes(
        bytes,
        (b, n) => _out(
          calloc<CipherBirdFileInspection>(),
          (o) => _stegoBytes.inspect(b, n, format.value, o),
          _inspectionOf,
        ),
      );

  /// Probe [bytes] for hidden data; see [stegoDetectHidden] for the caveats.
  StegoHiddenDataReport stegoDetectHiddenBytes(
    Uint8List bytes,
    MediaFormat format,
  ) => _withNativeBytes(
    bytes,
    (b, n) => _out(
      calloc<CipherBirdHiddenDataReport>(),
      (o) => _stegoBytes.detectHidden(b, n, format.value, o),
      _hiddenReportOf,
    ),
  );

  /// Digest of the decoded content of [bytes].
  Uint8List stegoContentDigestOf(Uint8List bytes, MediaFormat format) =>
      _withNativeBytes(
        bytes,
        (b, n) => _buf((o) => _stegoBytes.contentDigest(b, n, o)),
      );
}
