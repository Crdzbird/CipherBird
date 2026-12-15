part of '../cipher_bird.dart';

/// What the engine read from an entropy source.
final class EntropyInfoResult {
  /// The path of the source file.
  final String path;

  /// The size of the source file in bytes.
  final int fileSize;

  /// How many read passes the engine made over the file.
  final int chunksRead;

  /// A conservative estimate of the source's entropy in bits.
  final double entropyBits;

  /// Holds the source's metadata.
  EntropyInfoResult({
    required this.path,
    required this.fileSize,
    required this.chunksRead,
    required this.entropyBits,
  });
}
