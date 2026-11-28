part of '../../cipher_bird.dart';

/// The engine refused a zstd input to [CipherBirdZstd.zstdDecompress].
final class ZstdException implements Exception {
  /// The exception for [refusal].
  const factory ZstdException(ZstdRefusal refusal) = ZstdException._;

  const ZstdException._(this.refusal);

  /// Why the input was refused.
  final ZstdRefusal refusal;

  @override
  String toString() => 'cipherbird: zstd input refused: ${refusal.name}';
}
