part of '../../../cipher_bird.dart';

/// The physical seal on bytes: key media and carriers held in memory, never
/// written to a file. The same key media bytes as a file give the same keys.
extension CipherBirdComposedBytes on CipherBird {
  /// [physicalSeal] on bytes; returns the carrier. [keyMediaFormat] is
  /// ignored and kept for compatibility.
  Uint8List physicalSealBytes({
    required Uint8List keyMedia,
    required Uint8List plaintext,
    required Uint8List cover,
    required MediaFormat coverFormat,
    Uint8List? aad,
    MediaFormat? keyMediaFormat,
  }) {
    final a = aad ?? Uint8List(0);
    return _withNativeAll(
      [keyMedia, plaintext, a, cover],
      (p) => _buf(
        (o) => _composedBytes.physicalSeal(
          p[0],
          keyMedia.length,
          p[1],
          plaintext.length,
          p[2],
          a.length,
          p[3],
          cover.length,
          coverFormat.value,
          o,
        ),
      ),
    );
  }

  /// [physicalOpen] on bytes. [keyMediaFormat] is ignored and kept for
  /// compatibility.
  Uint8List physicalOpenBytes({
    required Uint8List keyMedia,
    required Uint8List stego,
    required MediaFormat stegoFormat,
    Uint8List? aad,
    MediaFormat? keyMediaFormat,
  }) {
    final a = aad ?? Uint8List(0);
    return _withNativeAll(
      [keyMedia, a, stego],
      (p) => _buf(
        (o) => _composedBytes.physicalOpen(
          p[0],
          keyMedia.length,
          p[1],
          a.length,
          p[2],
          stego.length,
          stegoFormat.value,
          o,
        ),
      ),
    );
  }
}
