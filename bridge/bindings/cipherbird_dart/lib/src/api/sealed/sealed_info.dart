part of '../../cipher_bird.dart';

/// Public metadata carried by a sealed envelope (no secrets).
final class SealedInfo {
  /// The envelope format version.
  final int version;

  /// Assurance tier this envelope was sealed with.
  final SealedTier suite;

  /// Whether the envelope is a stream preamble rather than a one-shot seal.
  final bool streaming;

  /// The fingerprint of the recipient key the envelope is addressed to.
  final Uint8List fingerprint;

  /// The length of the KEM ciphertext inside the envelope.
  final int kemCiphertextLen;

  /// Holds the envelope's public metadata.
  SealedInfo({
    required this.version,
    required this.suite,
    required this.streaming,
    required this.fingerprint,
    required this.kemCiphertextLen,
  });
}
