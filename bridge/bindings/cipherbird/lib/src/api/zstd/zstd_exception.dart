part of '../../cipher_bird.dart';

/// The engine refused a zstd input to [CipherBirdZstd.zstdDecompress].
final class ZstdException implements Exception {
  /// The exception for [refusal], with the engine failure [cause] behind it.
  const factory ZstdException(
    ZstdRefusal refusal, [
    CipherBirdException? cause,
  ]) = ZstdException._;

  const ZstdException._(this.refusal, [this.cause]);

  /// Why the input was refused.
  final ZstdRefusal refusal;

  /// The engine failure, with its `CipherBirdStatus` code and message; null
  /// when the exception was built without one.
  final CipherBirdException? cause;

  @override
  String toString() => 'cipherbird: zstd input refused: ${refusal.name}';
}
