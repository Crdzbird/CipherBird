part of '../../../cipher_bird.dart';

/// The image-factor seal on bytes: the reference image and the carriers are
/// held in memory, never written to a file.
extension CipherBirdImageFactorBytes on CipherBird {
  /// [imageFactorSeal] on bytes; returns the carrier. [referenceFormat] is
  /// ignored and kept for compatibility.
  Uint8List imageFactorSealBytes({
    required Uint8List oprfSecretSeed,
    required Uint8List referenceImage,
    required Uint8List plaintext,
    required Uint8List cover,
    required MediaFormat coverFormat,
    Uint8List? aad,
    MediaFormat? referenceFormat,
  }) {
    final a = aad ?? Uint8List(0);
    return _withNativeAll(
      [oprfSecretSeed, referenceImage, plaintext, a, cover],
      (p) => _buf(
        (o) => _composedBytes.imageFactorSeal(
          p[0],
          oprfSecretSeed.length,
          p[1],
          referenceImage.length,
          p[2],
          plaintext.length,
          p[3],
          a.length,
          p[4],
          cover.length,
          coverFormat.value,
          o,
        ),
      ),
    );
  }

  /// [imageFactorOpen] on bytes. [referenceFormat] is ignored and kept for
  /// compatibility.
  Uint8List imageFactorOpenBytes({
    required Uint8List oprfSecretSeed,
    required Uint8List referenceImage,
    required Uint8List stego,
    required MediaFormat stegoFormat,
    Uint8List? aad,
    MediaFormat? referenceFormat,
  }) {
    final a = aad ?? Uint8List(0);
    return _withNativeAll(
      [oprfSecretSeed, referenceImage, a, stego],
      (p) => _buf(
        (o) => _composedBytes.imageFactorOpen(
          p[0],
          oprfSecretSeed.length,
          p[1],
          referenceImage.length,
          p[2],
          a.length,
          p[3],
          stego.length,
          stegoFormat.value,
          o,
        ),
      ),
    );
  }
}
